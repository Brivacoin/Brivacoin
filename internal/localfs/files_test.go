package localfs

import (
	"bytes"
	"crypto/rand"
	"path/filepath"
	"testing"
)

func TestSealedStateAndAtomicReplace(t *testing.T) {
	seed := make([]byte, 64)
	rand.Read(seed)
	plain := []byte("private filenames and replica metadata")
	one, err := Seal(seed, plain, "catalog")
	if err != nil {
		t.Fatal(err)
	}
	two, _ := Seal(seed, plain, "catalog")
	if bytes.Equal(one, two) {
		t.Fatal("reused envelope")
	}
	opened, err := Open(seed, one, "catalog")
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatal("roundtrip", err)
	}
	if _, err = Open(seed, one, "other-domain"); err == nil {
		t.Fatal("domain substitution")
	}
	one[len(one)-1] ^= 1
	if _, err = Open(seed, one, "catalog"); err == nil {
		t.Fatal("tamper accepted")
	}
	p := filepath.Join(t.TempDir(), "state")
	if err = AtomicWrite(p, two); err != nil {
		t.Fatal(err)
	}
	if err = AtomicWrite(p, []byte("replacement")); err != nil {
		t.Fatal(err)
	}
	got, err := Read(p, 32)
	if err != nil || string(got) != "replacement" {
		t.Fatal(err)
	}
	if _, err = Read(p, 2); err == nil {
		t.Fatal("size limit bypass")
	}
}
