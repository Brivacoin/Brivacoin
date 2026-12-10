package wallet

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	bip39 "github.com/tyler-smith/go-bip39"
)

func mustWallet(t *testing.T) *Wallet {
	t.Helper()
	w, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func TestGenerateAndRecover(t *testing.T) {
	w := mustWallet(t)
	if len(strings.Fields(w.Mnemonic())) != 12 || !bip39.IsMnemonicValid(w.Mnemonic()) {
		t.Fatal("not a valid 12-word mnemonic")
	}
	if !ValidateAddress(w.Address()) {
		t.Fatal("invalid generated IBR address")
	}
	restored, err := FromMnemonic(w.Mnemonic(), "")
	if err != nil {
		t.Fatal(err)
	}
	if restored.Address() != w.Address() || !bytes.Equal(restored.Seed(), w.Seed()) {
		t.Fatal("recovery changed identity")
	}
	if mustWallet(t).Address() == w.Address() {
		t.Fatal("distinct random wallets have same identity")
	}
}

func TestNFKDAndDomainSeparation(t *testing.T) {
	m := mustWallet(t).Mnemonic()
	a, err := FromMnemonic(m, "caf\u00e9")
	if err != nil {
		t.Fatal(err)
	}
	b, err := FromMnemonic(m, "cafe\u0301")
	if err != nil {
		t.Fatal(err)
	}
	if a.Address() != b.Address() {
		t.Fatal("BIP39 passphrase not NFKD normalized")
	}
	without, err := FromMnemonic(m, "")
	if err != nil {
		t.Fatal(err)
	}
	if a.Address() == without.Address() {
		t.Fatal("BIP39 passphrase ignored")
	}
	k1, _ := a.DeriveKey("files/v2", []byte("salt-a"))
	k2, _ := a.DeriveKey("p2p/v2", []byte("salt-a"))
	k3, _ := a.DeriveKey("files/v2", []byte("salt-b"))
	if k1 == k2 || k1 == k3 {
		t.Fatal("key contexts are not separated")
	}
	if _, err := a.DeriveKey("", nil); err == nil {
		t.Fatal("empty key context accepted")
	}
}

func TestSigningAndSecretCopies(t *testing.T) {
	w := mustWallet(t)
	message := []byte("IBR/test-message/v2")
	sig := w.Sign(message)
	if !ed25519.Verify(w.PublicKey(), message, sig) {
		t.Fatal("signature invalid")
	}
	message[0] ^= 1
	if ed25519.Verify(w.PublicKey(), message, sig) {
		t.Fatal("modified message accepted")
	}
	seed := w.Seed()
	original := seed[0]
	seed[0] ^= 1
	if w.Seed()[0] != original {
		t.Fatal("Seed returned internal storage")
	}
	public := w.PublicKey()
	public[0] ^= 1
	if bytes.Equal(public, w.PublicKey()) {
		t.Fatal("PublicKey returned internal storage")
	}
}

func TestMnemonicAndAddressValidation(t *testing.T) {
	w := mustWallet(t)
	words := strings.Fields(w.Mnemonic())
	if _, err := FromMnemonic(strings.Join(words[:11], " "), ""); err == nil {
		t.Fatal("11 words accepted")
	}
	if _, err := FromMnemonic(w.Mnemonic()+" "+words[0], ""); err == nil {
		t.Fatal("13 words accepted")
	}
	for _, candidate := range bip39.GetWordList() {
		words[11] = candidate
		if !bip39.IsMnemonicValid(strings.Join(words, " ")) {
			break
		}
	}
	if _, err := FromMnemonic(strings.Join(words, " "), ""); err == nil {
		t.Fatal("bad mnemonic checksum accepted")
	}
	a := w.Address()
	if ValidateAddress(strings.ToUpper(a)) || ValidateAddress(a[:len(a)-1]) || ValidateAddress("eth1"+a[4:]) {
		t.Fatal("noncanonical address accepted")
	}
	for i := 4; i < len(a); i++ {
		b := []byte(a)
		if b[i] == 'a' {
			b[i] = 'b'
		} else {
			b[i] = 'a'
		}
		if ValidateAddress(string(b)) {
			t.Fatal("corrupted address checksum accepted")
		}
	}
	if AddressFromPublicKey([]byte{1}) != "" {
		t.Fatal("invalid public key accepted")
	}
}

func TestEncryptedWalletFile(t *testing.T) {
	w := mustWallet(t)
	path := filepath.Join(t.TempDir(), "wallet.shd")
	password := "test-only-password-not-a-key"
	if err := w.Save(path, password); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(w.Mnemonic())) || bytes.Contains(data, w.Seed()) {
		t.Fatal("plaintext secret found on disk")
	}
	loaded, err := Load(path, password)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Address() != w.Address() {
		t.Fatal("wallet changed during save/load")
	}
	if _, err := Load(path, "wrong-password-long-enough"); err == nil {
		t.Fatal("wrong password accepted")
	}
	if err := w.Save(path, password); err == nil {
		t.Fatal("existing wallet overwritten")
	}
	data[len(data)-1] ^= 1
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, password); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatal("wallet permissions are not private")
		}
	}
}

func TestEncryptedWalletUsesFreshSaltAndNonce(t *testing.T) {
	w := mustWallet(t)
	dir := t.TempDir()
	for _, name := range []string{"one.shd", "two.shd"} {
		if err := w.Save(filepath.Join(dir, name), "test-only-long-password"); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := os.ReadFile(filepath.Join(dir, "one.shd"))
	b, _ := os.ReadFile(filepath.Join(dir, "two.shd"))
	if bytes.Equal(a[8:24], b[8:24]) || bytes.Equal(a[24:36], b[24:36]) || bytes.Equal(a, b) {
		t.Fatal("encrypted wallet reused salt or nonce")
	}
}

func TestRejectUnsafeOrOversizedWalletFiles(t *testing.T) {
	w := mustWallet(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "oversized.shd")
	if err := w.Save(filepath.Join(dir, "short.shd"), "short"); err == nil {
		t.Fatal("short password accepted")
	}
	if err := os.WriteFile(path, make([]byte, maxWalletBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, "long-test-password"); err == nil {
		t.Fatal("oversized wallet accepted")
	}
	if _, err := Load(dir, "long-test-password"); err == nil {
		t.Fatal("directory accepted as wallet")
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "link.shd")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(link, "long-test-password"); err == nil {
			t.Fatal("symlink wallet accepted")
		}
	}
}

func TestIBRV2AddressAndWalletRejectLegacyFormats(t *testing.T) {
	w := mustWallet(t)
	if !strings.HasPrefix(w.Address(), "ibr1") || !ValidateAddress(w.Address()) {
		t.Fatal("new wallet does not use the IBR address namespace")
	}
	if ValidateAddress("shd1" + w.Address()[4:]) {
		t.Fatal("old ticker prefix silently accepted")
	}
	path := filepath.Join(t.TempDir(), "wallet-v2.enc")
	password := "versioned-test-password"
	if err := w.Save(path, password); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data[:8]) != "IBRWLT2\x00" {
		t.Fatal("wrong wallet envelope version")
	}
	copy(data[:8], []byte("SHDWLT1\x00"))
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, password); err == nil {
		t.Fatal("legacy wallet file silently migrated")
	}
}
