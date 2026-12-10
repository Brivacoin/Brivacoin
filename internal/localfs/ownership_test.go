package localfs

import (
	"bytes"
	"testing"

	"brivacoin.local/ibr/pkg/wallet"
)

func TestOtherWalletCannotOpenAnotherOwnersLocalCatalog(t *testing.T) {
	owner, err := wallet.Generate()
	if err != nil {
		t.Fatal(err)
	}
	other, err := wallet.Generate()
	if err != nil {
		t.Fatal(err)
	}
	ownerSeed, otherSeed := owner.Seed(), other.Seed()
	defer clear(ownerSeed)
	defer clear(otherSeed)
	plain := []byte("private file names, manifests and replica placements")
	sealed, err := Seal(ownerSeed, plain, "catalog")
	if err != nil {
		t.Fatal(err)
	}
	if string(sealed[:len(envelopeMagic)]) != "IBRLOCAL2" {
		t.Fatal("unexpected IBR local envelope")
	}
	if opened, err := Open(otherSeed, sealed, "catalog"); err == nil || opened != nil {
		t.Fatal("other wallet obtained another owner's private catalog")
	}
	opened, err := Open(ownerSeed, sealed, "catalog")
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatal("owner could not restore its own catalog", err)
	}
	legacy := append([]byte(nil), sealed...)
	copy(legacy[:9], []byte("SHDLOCAL1")) // Old-format rejection, not a migration path.
	if _, err := Open(ownerSeed, legacy, "catalog"); err == nil {
		t.Fatal("legacy local state was silently accepted")
	}
}
