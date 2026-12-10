// Package wallet implements Brivacoin's versioned, deterministic wallet format.
// BIP-39 describes the mnemonic/seed conversion; the Ed25519 derivation and IBR
// address format below are specific to Brivacoin and are not BIP-44 addresses.
package wallet

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	bip39 "github.com/tyler-smith/go-bip39"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/text/unicode/norm"
)

const (
	// A 12-word BIP-39 sentence carries 128 bits of generated entropy.
	entropyBits     = 128
	addressPrefix   = "ibr1"
	walletMagic     = "IBRWLT2\x00"
	maxWalletBytes  = 8192
	argonMemoryKiB  = 64 * 1024
	argonIterations = 3
	argonThreads    = 1
)

var addressEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// Wallet keeps secrets private to this package. Go cannot guarantee that all
// secret copies are erased from a managed heap; protect the running process.
type Wallet struct {
	mnemonic   string
	passphrase string
	seed       []byte
	private    ed25519.PrivateKey
	public     ed25519.PublicKey
}

// Generate creates a new wallet using the operating system CSPRNG.
func Generate() (*Wallet, error) {
	entropy := make([]byte, entropyBits/8)
	if _, err := io.ReadFull(rand.Reader, entropy); err != nil {
		return nil, fmt.Errorf("wallet entropy: %w", err)
	}
	defer wipe(entropy)
	m, err := bip39.NewMnemonic(entropy)
	if err != nil {
		return nil, err
	}
	return FromMnemonic(m, "")
}

// FromMnemonic validates the checksum and normalizes BIP-39 UTF-8 inputs using
// NFKD. A BIP-39 passphrase is distinct from the local wallet-file password.
func FromMnemonic(mnemonic, passphrase string) (*Wallet, error) {
	if len(mnemonic) > 1024 || len(passphrase) > 1024 {
		return nil, errors.New("wallet input too long")
	}
	mnemonic = strings.Join(strings.Fields(norm.NFKD.String(mnemonic)), " ")
	if len(strings.Fields(mnemonic)) != 12 || !bip39.IsMnemonicValid(mnemonic) {
		return nil, errors.New("expected a valid 12-word BIP-39 mnemonic")
	}
	passphrase = norm.NFKD.String(passphrase)
	seed := bip39.NewSeed(mnemonic, passphrase)
	key, err := derive(seed, "wallet-signing/v2", nil)
	if err != nil {
		wipe(seed)
		return nil, err
	}
	defer wipe(key[:])
	private := ed25519.NewKeyFromSeed(key[:])
	public := append(ed25519.PublicKey(nil), private.Public().(ed25519.PublicKey)...)
	return &Wallet{mnemonic: mnemonic, passphrase: passphrase, seed: seed, private: private, public: public}, nil
}

func (w *Wallet) Mnemonic() string             { return w.mnemonic }
func (w *Wallet) Address() string              { return AddressFromPublicKey(w.public) }
func (w *Wallet) PublicKey() ed25519.PublicKey { return append(ed25519.PublicKey(nil), w.public...) }
func (w *Wallet) Seed() []byte                 { return append([]byte(nil), w.seed...) }
func (w *Wallet) Sign(message []byte) []byte   { return ed25519.Sign(w.private, message) }

// DeriveKey creates a separate 256-bit key for each purpose and salt. Callers
// must use a stable, protocol-versioned purpose, such as "p2p-identity".
func (w *Wallet) DeriveKey(purpose string, salt []byte) ([32]byte, error) {
	return derive(w.seed, purpose, salt)
}

func derive(seed []byte, purpose string, salt []byte) ([32]byte, error) {
	var key [32]byte
	if len(purpose) == 0 || len(purpose) > 128 || len(salt) > 1024 {
		return key, errors.New("invalid key derivation context")
	}
	r := hkdf.New(sha256.New, seed, salt, []byte("IBR/v2/HKDF/"+purpose))
	_, err := io.ReadFull(r, key[:])
	return key, err
}

// AddressFromPublicKey returns a lowercase, checksummed address. The wire format
// is "ibr1" + base32(version || 20-byte public-key digest || 4-byte checksum).
// This is deliberately identified as IBR base32, not Bech32 or BIP-44.
func AddressFromPublicKey(public ed25519.PublicKey) string {
	if len(public) != ed25519.PublicKeySize {
		return ""
	}
	h := sha256.New()
	h.Write([]byte("IBR/v2/address\x00"))
	h.Write(public)
	payload := make([]byte, 25)
	payload[0] = 2
	copy(payload[1:21], h.Sum(nil)[:20])
	checksum := sha256.Sum256(append([]byte("IBR/v2/address-checksum\x00"), payload[:21]...))
	copy(payload[21:], checksum[:4])
	return addressPrefix + strings.ToLower(addressEncoding.EncodeToString(payload))
}

func ValidateAddress(address string) bool {
	if len(address) != 44 || !strings.HasPrefix(address, addressPrefix) || address != strings.ToLower(address) {
		return false
	}
	payload, err := addressEncoding.DecodeString(strings.ToUpper(address[len(addressPrefix):]))
	if err != nil || len(payload) != 25 || payload[0] != 2 {
		return false
	}
	checksum := sha256.Sum256(append([]byte("IBR/v2/address-checksum\x00"), payload[:21]...))
	return subtle.ConstantTimeCompare(payload[21:], checksum[:4]) == 1
}

type diskPayload struct {
	Version    int    `json:"version"`
	Mnemonic   string `json:"mnemonic"`
	Passphrase string `json:"passphrase"`
}

// Save writes a new password-encrypted wallet. It never replaces an existing
// wallet. A fully synced temporary file is linked atomically into its final
// name, so a concurrent creator cannot be overwritten. Parent directories must
// already exist; callers should create a private application directory.
func (w *Wallet) Save(path, password string) error {
	if len(password) < 12 || len(password) > 1024 {
		return errors.New("wallet password must contain 12 to 1024 bytes")
	}
	root, name, err := openWalletDirectory(path)
	if err != nil {
		return err
	}
	defer root.Close()
	payload, err := json.Marshal(diskPayload{Version: 2, Mnemonic: w.mnemonic, Passphrase: w.passphrase})
	if err != nil {
		return err
	}
	defer wipe(payload)
	salt := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	key := argon2.IDKey([]byte(password), salt, argonIterations, argonMemoryKiB, argonThreads, 32)
	defer wipe(key)
	gcm, err := newGCM(key)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	header := append(append(append([]byte(nil), []byte(walletMagic)...), salt...), nonce...)
	data := append(header, gcm.Seal(nil, nonce, payload, header)...)
	return writeNewAtomic(root, name, data)
}

// Load authenticates before parsing and caps file size before expensive work.
// KDF parameters are fixed by the version, never taken from untrusted files.
func Load(path, password string) (*Wallet, error) {
	if len(password) < 12 || len(password) > 1024 {
		return nil, errors.New("invalid wallet password length")
	}
	root, name, err := openWalletDirectory(path)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxWalletBytes || info.Size() < 52 {
		return nil, errors.New("invalid wallet file")
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("wallet file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxWalletBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxWalletBytes || len(data) < 52 || string(data[:8]) != walletMagic {
		return nil, errors.New("unsupported wallet file format")
	}
	key := argon2.IDKey([]byte(password), data[8:24], argonIterations, argonMemoryKiB, argonThreads, 32)
	defer wipe(key)
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, data[24:36], data[36:], data[:36])
	if err != nil {
		return nil, errors.New("incorrect password or corrupted wallet file")
	}
	defer wipe(plain)
	var p diskPayload
	decoder := json.NewDecoder(strings.NewReader(string(plain)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&p); err != nil || p.Version != 2 {
		return nil, errors.New("invalid wallet payload")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("trailing wallet data")
	}
	return FromMnemonic(p.Mnemonic, p.Passphrase)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// OpenRoot captures the caller-selected directory, preventing a parent rename
// or symlink race from redirecting subsequent file access outside that directory.
// The chosen parent itself may be a normal system symlink (for example macOS
// temporary directories); the wallet file may not be a symlink.
func openWalletDirectory(path string) (*os.Root, string, error) {
	name := filepath.Base(path)
	if path == "" || name == "." || name == string(filepath.Separator) {
		return nil, "", errors.New("invalid wallet filename")
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	return root, name, err
}

func writeNewAtomic(root *os.Root, finalName string, data []byte) error {
	var random [16]byte
	if _, err := io.ReadFull(rand.Reader, random[:]); err != nil {
		return err
	}
	temporary := ".wallet-" + hex.EncodeToString(random[:])
	f, err := root.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(temporary)
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	// Link is no-clobber on Unix and Windows (NTFS). Fail closed on filesystems
	// without hard links instead of falling back to a partially written wallet.
	if err = root.Link(temporary, finalName); err != nil {
		return fmt.Errorf("create wallet without overwriting: %w", err)
	}
	// Some Windows filesystems do not support directory fsync. File bytes were
	// already flushed before installation; directory durability is OS-dependent.
	if dir, err := root.Open("."); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
