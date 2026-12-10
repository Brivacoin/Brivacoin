package filecrypto

import (
	"bytes"
	"testing"

	"brivacoin.local/ibr/pkg/wallet"
)

// The founder is a public ledger beneficiary, never an encryption authority.
// Selecting a wallet for that role does not add an alternative decrypt path.
// All mnemonics are generated at test time; no test private key is committed.
func TestFounderAndUnrelatedWalletsHaveNoDecryptionPrivilege(t *testing.T) {
	owner, err := wallet.Generate()
	if err != nil {
		t.Fatal(err)
	}
	founder, err := wallet.Generate()
	if err != nil {
		t.Fatal(err)
	}
	unrelated, err := wallet.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if owner.Address() == founder.Address() || owner.Address() == unrelated.Address() {
		t.Fatal("independent test wallets must have distinct identities")
	}
	ownerSeed := owner.Seed()
	defer clear(ownerSeed)
	plain := bytes.Repeat([]byte("only this file owner's key can decrypt this content\n"), 1400)
	shards := make(map[string][]byte)
	m, err := Encrypt(ownerSeed, "private.bin", bytes.NewReader(plain), func(hash string, ciphertext []byte) error {
		shards[hash] = append([]byte(nil), ciphertext...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := SealManifest(ownerSeed, m)
	if err != nil {
		t.Fatal(err)
	}
	for name, other := range map[string]*wallet.Wallet{"founder-beneficiary": founder, "unrelated-wallet": unrelated} {
		t.Run(name, func(t *testing.T) {
			seed := other.Seed()
			defer clear(seed)
			if opened, err := OpenManifest(seed, sealed); err == nil || opened != nil {
				t.Fatal("a nonowner decrypted the encrypted manifest")
			}
			var out bytes.Buffer
			fetched := 0
			err := Decrypt(seed, m, func(hash string) ([]byte, error) {
				fetched++
				return shards[hash], nil
			}, &out)
			if err == nil || out.Len() != 0 || fetched != 0 {
				t.Fatal("a nonowner bypassed manifest authentication or obtained plaintext")
			}
			// A public founder address cannot substitute for a secret seed.
			if _, err := OpenManifest([]byte(other.Address()), sealed); err == nil {
				t.Fatal("a public address was accepted as a decryption key")
			}
		})
	}
	// Recovery works for the owner because the same BIP-39 secret is restored,
	// not because any account was given a privileged role.
	restored, err := wallet.FromMnemonic(owner.Mnemonic(), "")
	if err != nil {
		t.Fatal(err)
	}
	restoredSeed := restored.Seed()
	defer clear(restoredSeed)
	opened, err := OpenManifest(restoredSeed, sealed)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := Decrypt(restoredSeed, opened, func(hash string) ([]byte, error) { return shards[hash], nil }, &out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), plain) {
		t.Fatal("owner recovery did not reconstruct the exact original file")
	}
}

func TestIBRManifestRejectsLegacyTickerEnvelope(t *testing.T) {
	seed, m, _ := encrypted(t, []byte("format compatibility must be explicit"))
	sealed, err := SealManifest(seed, m)
	if err != nil {
		t.Fatal(err)
	}
	if string(sealed[:8]) != "IBRMAN02" {
		t.Fatal("unexpected IBR manifest envelope")
	}
	legacy := append([]byte(nil), sealed...)
	copy(legacy[:8], []byte("SHDMAN01")) // Deliberate old-format negative fixture.
	if _, err := OpenManifest(seed, legacy); err == nil {
		t.Fatal("legacy ticker envelope accepted without explicit migration")
	}
}
