package filecrypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"brivacoin.local/ibr/pkg/storage"
)

func randomSeed(t *testing.T) []byte {
	t.Helper()
	seed := make([]byte, 64)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	return seed
}

func encrypted(t *testing.T, data []byte) ([]byte, *Manifest, map[string][]byte) {
	t.Helper()
	seed := randomSeed(t)
	shards := map[string][]byte{}
	m, err := Encrypt(seed, "sample.bin", bytes.NewReader(data), func(h string, b []byte) error { shards[h] = append([]byte(nil), b...); return nil })
	if err != nil {
		t.Fatal(err)
	}
	return seed, m, shards
}

// This is the requested end-to-end local storage test: a real source file is
// encrypted, split, stored inside vault.dat, reopened, and reconstructed.
func TestFileVaultRoundTrip(t *testing.T) {
	dir := t.TempDir()
	original := bytes.Repeat([]byte("ShardVault confidential sample; no host receives these bytes.\n"), 140000)
	source := filepath.Join(dir, "sample.bin")
	if err := os.WriteFile(source, original, 0600); err != nil {
		t.Fatal(err)
	}
	input, err := os.Open(source)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	vaultPath := filepath.Join(dir, "vault.dat")
	vault, err := storage.Create(vaultPath, 24*1024*1024)
	if err != nil {
		t.Fatal(err)
	}
	seed := randomSeed(t)
	m, err := Encrypt(seed, "sample.bin", input, func(h string, b []byte) error {
		stored, e := vault.Put(b)
		if e != nil {
			return e
		}
		if stored != h {
			return errors.New("wrong storage hash")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Shards) < 2 {
		t.Fatal("test must exercise multiple shards")
	}
	for i, s := range m.Shards {
		if i < len(m.Shards)-1 && s.Size != storage.ShardSize {
			t.Fatal("non-final shard is not 4 MiB")
		}
	}
	sealed, err := SealManifest(seed, m)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, []byte("sample.bin")) {
		t.Fatal("manifest leaks original filename")
	}
	if err = vault.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, original[:512]) {
		t.Fatal("vault contains original plaintext")
	}
	vault, err = storage.Open(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	defer vault.Close()
	m, err = OpenManifest(seed, sealed)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "restored.bin")
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err = Decrypt(seed, m, vault.Get, out); err != nil {
		t.Fatal(err)
	}
	if err = out.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Fatal("reconstructed file differs")
	}
	sum := sha256.Sum256(original)
	if hex.EncodeToString(sum[:]) != m.SHA256 {
		t.Fatal("original hash mismatch")
	}
}

func TestEmptyAndExactChunkBoundary(t *testing.T) {
	for _, size := range []int{0, 1, PlainChunkSize, PlainChunkSize + 1} {
		t.Run(stringSize(size), func(t *testing.T) {
			original := bytes.Repeat([]byte{0x49}, size)
			seed, m, shards := encrypted(t, original)
			var out bytes.Buffer
			if err := Decrypt(seed, m, func(h string) ([]byte, error) { return shards[h], nil }, &out); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out.Bytes(), original) {
				t.Fatal("boundary reconstruction differs")
			}
			if size == 0 && (len(m.Shards) != 1 || m.Shards[0].Size != 16) {
				t.Fatal("empty file must have authenticated GCM record")
			}
		})
	}
}

func stringSize(n int) string {
	if n == 0 {
		return "empty"
	}
	if n == 1 {
		return "single-byte"
	}
	if n == PlainChunkSize {
		return "exact-chunk"
	}
	return "chunk-plus-one"
}

func TestFreshFileKeysAndManifestNonces(t *testing.T) {
	seed, m, _ := encrypted(t, []byte("same input"))
	m2, err := Encrypt(seed, "sample.bin", bytes.NewReader([]byte("same input")), func(string, []byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if m.Salt == m2.Salt || m.ID == m2.ID || m.Shards[0].Hash == m2.Shards[0].Hash {
		t.Fatal("encryption repeated key/nonce context")
	}
	a, err := SealManifest(seed, m)
	if err != nil {
		t.Fatal(err)
	}
	b, err := SealManifest(seed, m)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("manifest encryption reused randomness")
	}
}

func TestManifestTamperingRejectedBeforeOutput(t *testing.T) {
	seed, m, shards := encrypted(t, bytes.Repeat([]byte{42}, PlainChunkSize+17))
	for _, mutation := range []string{"name", "size", "order", "truncate", "salt", "hash", "mac", "version"} {
		t.Run(mutation, func(t *testing.T) {
			bad := *m
			bad.Shards = append([]Shard(nil), m.Shards...)
			switch mutation {
			case "name":
				bad.Name = "different.bin"
			case "size":
				bad.Size--
			case "order":
				bad.Shards[0], bad.Shards[1] = bad.Shards[1], bad.Shards[0]
			case "truncate":
				bad.Shards = bad.Shards[:1]
				bad.Size = PlainChunkSize
			case "salt":
				bad.Salt = hex.EncodeToString(make([]byte, 32))
			case "hash":
				bad.SHA256 = hex.EncodeToString(make([]byte, 32))
			case "mac":
				bad.Authentication = hex.EncodeToString(make([]byte, 32))
			case "version":
				bad.Version++
			}
			var out bytes.Buffer
			fetches := 0
			if err := Decrypt(seed, &bad, func(h string) ([]byte, error) { fetches++; return shards[h], nil }, &out); err == nil {
				t.Fatal("modified manifest accepted")
			}
			if out.Len() != 0 || fetches != 0 {
				t.Fatal("invalid manifest fetched or wrote data")
			}
		})
	}
}

func TestCiphertextAndWrongSeedRejected(t *testing.T) {
	seed, m, shards := encrypted(t, []byte("authenticated plaintext"))
	var out bytes.Buffer
	if err := Decrypt(randomSeed(t), m, func(h string) ([]byte, error) { return shards[h], nil }, &out); err == nil {
		t.Fatal("wrong seed accepted")
	}
	shards[m.Shards[0].Hash][0] ^= 1
	if err := Decrypt(seed, m, func(h string) ([]byte, error) { return shards[h], nil }, &out); err == nil {
		t.Fatal("changed ciphertext accepted")
	}
	if out.Len() != 0 {
		t.Fatal("unauthenticated plaintext written")
	}
}

func TestGCMTagCheckedEvenWhenShardHashMatches(t *testing.T) {
	seed, m, shards := encrypted(t, []byte("authenticated plaintext"))
	data := shards[m.Shards[0].Hash]
	data[len(data)-1] ^= 1
	h := sha256.Sum256(data)
	m.Shards[0].Hash = hex.EncodeToString(h[:])
	if err := authenticate(seed, m); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Decrypt(seed, m, func(string) ([]byte, error) { return data, nil }, &out); err == nil {
		t.Fatal("bad GCM tag accepted")
	}
	if out.Len() != 0 {
		t.Fatal("GCM failure released plaintext")
	}
}

func TestEncryptedManifestTamperAndWrongKey(t *testing.T) {
	seed, m, _ := encrypted(t, []byte("manifest secret"))
	sealed, err := SealManifest(seed, m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = OpenManifest(randomSeed(t), sealed); err == nil {
		t.Fatal("wrong manifest key accepted")
	}
	for _, i := range []int{0, 8, 40, 52, len(sealed) - 1} {
		bad := append([]byte(nil), sealed...)
		bad[i] ^= 1
		if _, err = OpenManifest(seed, bad); err == nil {
			t.Fatalf("changed manifest byte %d accepted", i)
		}
	}
	if _, err = OpenManifest(seed, sealed[:10]); err == nil {
		t.Fatal("short manifest accepted")
	}
}

func TestRejectInvalidNamesAndSeed(t *testing.T) {
	seed := randomSeed(t)
	for _, name := range []string{"", "../secret", "folder/file", "folder\\file", "name\x00", ".."} {
		if _, err := Encrypt(seed, name, bytes.NewReader(nil), func(string, []byte) error { return nil }); err == nil {
			t.Fatalf("accepted name %q", name)
		}
	}
	if _, err := Encrypt([]byte("weak"), "file.bin", bytes.NewReader(nil), func(string, []byte) error { return nil }); err == nil {
		t.Fatal("weak seed accepted")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

type shortWriter struct{}

func (shortWriter) Write(b []byte) (int, error) { return len(b) - 1, nil }

func TestSinkAndDestinationErrorsPropagate(t *testing.T) {
	want := errors.New("upload failed")
	if _, err := Encrypt(randomSeed(t), "file.bin", bytes.NewReader([]byte("x")), func(string, []byte) error { return want }); !errors.Is(err, want) {
		t.Fatalf("lost sink failure: %v", err)
	}
	seed, m, shards := encrypted(t, []byte("a long enough record"))
	if err := Decrypt(seed, m, func(h string) ([]byte, error) { return shards[h], nil }, shortWriter{}); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short output accepted: %v", err)
	}
}
