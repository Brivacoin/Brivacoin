// Package filecrypto encrypts files before handing any bytes to a storage host.
// Each file has a fresh random salt and a separate AES-256 key. Streaming AEAD
// records become content-addressed shards of at most 4 MiB.
package filecrypto

import (
	"brivacoin.local/ibr/pkg/policy"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"brivacoin.local/ibr/pkg/storage"
	"golang.org/x/crypto/hkdf"
)

const (
	Version       = 2
	PuzzleVersion = 3
	// GCM's 16-byte authentication tag is included in each 4 MiB shard.
	PlainChunkSize         = storage.ShardSize - 16
	MaxFileSize      int64 = 2 * 1024 * 1024 * 1024 * 1024
	MaxManifestBytes       = 96 * 1024 * 1024
	maxShards              = int((MaxFileSize + PlainChunkSize - 1) / PlainChunkSize)
)

type Shard struct {
	Hash string `json:"hash"`
	Size int    `json:"size"`
}

// Manifest contains no decryption key. It must still be encrypted at rest to
// hide filenames, original sizes, content hashes and the retrieval map.
// Authentication protects every field even when Decrypt receives the result of
// Encrypt directly instead of loading a sealed manifest.
type Manifest struct {
	RecoveryHosts  uint8   `json:"recovery_hosts,omitempty"`
	Version        int     `json:"version"`
	ID             string  `json:"id"`
	Name           string  `json:"name"`
	Size           int64   `json:"size"`
	Salt           string  `json:"salt"`
	SHA256         string  `json:"sha256"`
	Shards         []Shard `json:"shards"`
	Authentication string  `json:"authentication"`
}

func derived(seed, salt []byte, purpose string) ([32]byte, error) {
	var key [32]byte
	// Decryption authority comes only from the owner's secret seed. The founder
	// beneficiary address, validator identity and ledger roles are deliberately
	// absent from this function; there is no administrator/master-key branch.
	if len(seed) != 64 {
		return key, errors.New("expected a 64-byte BIP-39 seed")
	}
	if len(salt) != 32 {
		return key, errors.New("invalid key-derivation salt")
	}
	_, err := io.ReadFull(hkdf.New(sha256.New, seed, salt, []byte("IBR/"+purpose+"/v2")), key[:])
	return key, err
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func nonceFor(index uint64) [12]byte {
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], index)
	return nonce
}

func chunkAAD(id []byte, index uint64, plainSize int) []byte {
	b := make([]byte, 0, 64)
	b = append(b, []byte("IBR/file-chunk/v2\x00")...)
	b = append(b, id...)
	var suffix [12]byte
	binary.BigEndian.PutUint64(suffix[:8], index)
	binary.BigEndian.PutUint32(suffix[8:], uint32(plainSize))
	return append(b, suffix[:]...)
}

func validName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 255 || !utf8.ValidString(name) || strings.ContainsAny(name, "/\\") {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// Encrypt streams src into bounded ciphertext shards. emit must retain any
// desired copy of data before returning. On failure, already emitted shards are
// uncommitted orphans; a storage contract should expire them or retry by hash.
func Encrypt(seed []byte, name string, src io.Reader, emit func(string, []byte) error) (*Manifest, error) {
	return encrypt(seed, name, src, emit, 0, 0)
}

// EncryptPuzzle balances the original bytes across exactly records independent
// GCM records. The signed lease still commits to a 16-byte tag per fragment.
// The encrypted manifest signs both the layout version and each exact length.
func EncryptPuzzle(seed []byte, name string, src io.Reader, size int64, records int, emit func(string, []byte) error) (*Manifest, error) {
	if !validPuzzleLayout(size, records) {
		return nil, errors.New("invalid puzzle layout")
	}
	return encrypt(seed, name, src, emit, size, records)
}

func validPuzzleLayout(size int64, records int) bool {
	if size < 0 || size > MaxFileSize || records < 1 || records > maxShards || int64(records) > max(1, size) {
		return false
	}
	minimum := max(1, (size+PlainChunkSize-1)/PlainChunkSize)
	// Splitting small inputs or rounding up to a multiple of ten hosts
	// requires at most nine additional records. Reject unbounded layouts.
	return int64(records) >= minimum && int64(records) < minimum+10
}

func puzzlePlainSize(size int64, records, index int) int {
	n := size / int64(records)
	if int64(index) < size%int64(records) {
		n++
	}
	return int(n)
}

func encrypt(seed []byte, name string, src io.Reader, emit func(string, []byte) error, size int64, records int) (*Manifest, error) {
	if !validName(name) {
		return nil, errors.New("file name must be a plain, bounded name without path separators or control characters")
	}
	if src == nil || emit == nil {
		return nil, errors.New("reader and shard sink are required")
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	key, err := derived(seed, salt, "file-key")
	if err != nil {
		return nil, err
	}
	defer clear(key[:])
	aead, err := newAEAD(key[:])
	if err != nil {
		return nil, err
	}
	m := &Manifest{Version: Version, ID: hex.EncodeToString(id), Name: name, Salt: hex.EncodeToString(salt), Shards: make([]Shard, 0)}
	original := sha256.New()
	bufferSize := PlainChunkSize
	if records > 0 {
		m.Version = PuzzleVersion
		bufferSize = puzzlePlainSize(size, records, 0)
	}
	buf := make([]byte, bufferSize)
	defer clear(buf)
	for index := uint64(0); ; index++ {
		part := buf
		if records > 0 {
			if int(index) == records {
				var extra [1]byte
				if n, err := io.ReadFull(src, extra[:]); n != 0 || err != io.EOF {
					return nil, errors.New("source changed during puzzle encryption")
				}
				break
			}
			part = buf[:puzzlePlainSize(size, records, int(index))]
		}
		n, readErr := io.ReadFull(src, part)
		if records > 0 && readErr != nil {
			return nil, fmt.Errorf("incomplete puzzle input: %w", readErr)
		}
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return nil, readErr
		}
		if n == 0 && index > 0 {
			break
		}
		if int64(n) > MaxFileSize-m.Size || len(m.Shards) >= maxShards {
			return nil, errors.New("file exceeds 2 TiB format limit")
		}
		_, _ = original.Write(buf[:n])
		m.Size += int64(n)
		nonce := nonceFor(index)
		ciphertext := aead.Seal(nil, nonce[:], buf[:n], chunkAAD(id, index, n))
		h := sha256.Sum256(ciphertext)
		hash := hex.EncodeToString(h[:])
		if err = emit(hash, ciphertext); err != nil {
			return nil, err
		}
		m.Shards = append(m.Shards, Shard{Hash: hash, Size: len(ciphertext)})
		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
	}
	m.SHA256 = hex.EncodeToString(original.Sum(nil))
	if err = authenticate(seed, m); err != nil {
		return nil, err
	}
	return m, nil
}

func canonical(m *Manifest) ([]byte, error) {
	copyManifest := *m
	copyManifest.Authentication = ""
	return json.Marshal(copyManifest)
}

func authentication(seed []byte, m *Manifest) ([]byte, error) {
	salt, err := hex.DecodeString(m.Salt)
	if err != nil {
		return nil, err
	}
	key, err := derived(seed, salt, "manifest-auth")
	if err != nil {
		return nil, err
	}
	defer clear(key[:])
	data, err := canonical(m)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, key[:])
	_, _ = mac.Write(data)
	return mac.Sum(nil), nil
}

func authenticate(seed []byte, m *Manifest) error {
	mac, err := authentication(seed, m)
	if err != nil {
		return err
	}
	m.Authentication = hex.EncodeToString(mac)
	return nil
}

func validHex(s string, n int) bool {
	if len(s) != n*2 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

// Validate authenticates and checks the whole manifest before plaintext is
// written. This also prevents a malicious truncated manifest from being accepted
// as a successfully reconstructed smaller file.
func Validate(seed []byte, m *Manifest) error {
	if m == nil || (m.Version != Version && m.Version != PuzzleVersion) || !validName(m.Name) || m.Size < 0 || m.Size > MaxFileSize ||
		!validHex(m.ID, 16) || !validHex(m.Salt, 32) || !validHex(m.SHA256, 32) || !validHex(m.Authentication, 32) {
		return errors.New("invalid file manifest")
	}
	want := (m.Size + PlainChunkSize - 1) / PlainChunkSize
	if want == 0 {
		want = 1
	}
	hosts := int(m.RecoveryHosts)
	stripes, k := policy.RecoveryLayout(m.Size, hosts, PlainChunkSize)
	if hosts != 0 {
		if m.Version != PuzzleVersion || stripes == 0 || len(m.Shards) != stripes*hosts {
			return errors.New("invalid recovery shard count")
		}
	} else if m.Version == PuzzleVersion {
		if !validPuzzleLayout(m.Size, len(m.Shards)) {
			return errors.New("invalid puzzle shard count")
		}
	} else if len(m.Shards) != int(want) || len(m.Shards) > maxShards {
		return errors.New("invalid manifest shard count")
	}
	remaining := m.Size
	for i, s := range m.Shards {
		plain := int64(PlainChunkSize)
		if hosts != 0 {
			plain = int64(policy.RecoveryPieceBytes(m.Size, hosts, stripes, k, i) - 16)
		} else if m.Version == PuzzleVersion {
			plain = int64(puzzlePlainSize(m.Size, len(m.Shards), i))
		} else if remaining < plain {
			plain = remaining
		}
		if !storage.ValidHash(s.Hash) || s.Size != int(plain)+16 || s.Size > storage.ShardSize {
			return fmt.Errorf("invalid manifest shard %d", i)
		}
		remaining -= plain
	}
	wantMAC, err := authentication(seed, m)
	if err != nil {
		return err
	}
	gotMAC, _ := hex.DecodeString(m.Authentication)
	if !hmac.Equal(gotMAC, wantMAC) {
		return errors.New("file manifest authentication failed")
	}
	return nil
}

// Decrypt verifies manifest authentication, shard hashes, per-record GCM tags,
// ordering, total length and the original SHA-256. Use a temporary destination
// and rename only on success: a late network/corruption error may follow already
// written, individually authenticated plaintext records.
func Decrypt(seed []byte, m *Manifest, fetch func(string) ([]byte, error), dst io.Writer) error {
	if fetch == nil || dst == nil {
		return errors.New("shard source and destination are required")
	}
	if err := Validate(seed, m); err != nil {
		return err
	}
	if m.RecoveryHosts != 0 {
		return decryptRecovery(context.Background(), seed, m, func(_ context.Context, sh Shard) ([]byte, error) { return fetch(sh.Hash) }, dst, false)
	}
	salt, _ := hex.DecodeString(m.Salt)
	id, _ := hex.DecodeString(m.ID)
	key, err := derived(seed, salt, "file-key")
	if err != nil {
		return err
	}
	defer clear(key[:])
	aead, err := newAEAD(key[:])
	if err != nil {
		return err
	}
	hash := sha256.New()
	written := int64(0)
	for i, s := range m.Shards {
		data, err := fetch(s.Hash)
		if err != nil {
			return fmt.Errorf("fetch shard %d: %w", i, err)
		}
		if len(data) != s.Size {
			return fmt.Errorf("shard %d length mismatch", i)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != s.Hash {
			return fmt.Errorf("shard %d SHA-256 mismatch", i)
		}
		nonce := nonceFor(uint64(i))
		plain, err := aead.Open(nil, nonce[:], data, chunkAAD(id, uint64(i), len(data)-aead.Overhead()))
		if err != nil {
			return fmt.Errorf("shard %d authentication failed", i)
		}
		_, _ = hash.Write(plain)
		n, writeErr := dst.Write(plain)
		clear(plain)
		if writeErr != nil {
			return writeErr
		}
		if n != len(data)-aead.Overhead() {
			return io.ErrShortWrite
		}
		written += int64(n)
	}
	if written != m.Size || hex.EncodeToString(hash.Sum(nil)) != m.SHA256 {
		return errors.New("reconstructed file integrity mismatch")
	}
	return nil
}

var manifestMagic = []byte("IBRMAN02")

// SealManifest creates a fresh encrypted envelope on each call. Its key is
// independently derived from a new random salt, separate from file encryption.
func SealManifest(seed []byte, m *Manifest) ([]byte, error) {
	if err := Validate(seed, m); err != nil {
		return nil, err
	}
	plain, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	if len(plain) > MaxManifestBytes {
		return nil, errors.New("manifest exceeds size limit")
	}
	salt := make([]byte, 32)
	if _, err = rand.Read(salt); err != nil {
		return nil, err
	}
	key, err := derived(seed, salt, "manifest-envelope")
	if err != nil {
		return nil, err
	}
	defer clear(key[:])
	aead, err := newAEAD(key[:])
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	header := make([]byte, 0, len(manifestMagic)+len(salt)+len(nonce))
	header = append(header, manifestMagic...)
	header = append(header, salt...)
	header = append(header, nonce...)
	return aead.Seal(header, nonce, plain, header), nil
}

// OpenManifest rejects oversized input before decoding, unknown JSON fields,
// trailing documents, damaged envelopes and unauthenticated metadata.
func OpenManifest(seed []byte, data []byte) (*Manifest, error) {
	const headerSize = 8 + 32 + 12
	if len(data) < headerSize+16 || len(data) > MaxManifestBytes+headerSize+16 || !bytes.Equal(data[:8], manifestMagic) {
		return nil, errors.New("invalid encrypted manifest")
	}
	key, err := derived(seed, data[8:40], "manifest-envelope")
	if err != nil {
		return nil, err
	}
	defer clear(key[:])
	aead, err := newAEAD(key[:])
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, data[40:52], data[headerSize:], data[:headerSize])
	if err != nil {
		return nil, errors.New("encrypted manifest authentication failed")
	}
	defer clear(plain)
	var m Manifest
	decoder := json.NewDecoder(bytes.NewReader(plain))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&m); err != nil {
		return nil, errors.New("invalid manifest encoding")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return nil, errors.New("trailing manifest data")
	}
	if err = Validate(seed, &m); err != nil {
		return nil, err
	}
	return &m, nil
}
