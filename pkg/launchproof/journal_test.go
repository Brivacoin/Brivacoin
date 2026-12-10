package launchproof

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"brivacoin.local/ibr/pkg/launchdisk"
	"brivacoin.local/ibr/pkg/wallet"
)

func TestJournalGapsIdentityAndCleanup(t *testing.T) {
	dir := t.TempDir()
	gen := strings.Repeat("a", 64)
	op := bytes.Repeat([]byte{1}, 32)
	receiver := wallet.AddressFromPublicKey(op)
	restart := func() *Journal {
		j, e := Open(dir, gen, 3600, op, receiver)
		if e != nil {
			t.Fatal(e)
		}
		return j
	}
	j := restart()
	if err := j.Prepare(); err != nil {
		t.Fatal(err)
	}
	// These shapes deliberately contain no valid timestamp or signature.
	cert := bytes.Repeat([]byte{9}, 3700)
	id := sha256.Sum256(cert)
	proof := make([]byte, proofSize)
	copy(proof, id[:])
	for _, n := range []uint64{0, 1, 2, 4, 5, 167, 168, 170} {
		if e := j.store(n, proof, cert); e != nil {
			t.Fatal(e)
		}
	}
	if j.store(170, proof, cert) == nil || j.store(10, proof, cert) == nil {
		t.Fatal("duplicate")
	}
	j = restart()
	if !slices.Equal(j.Hours(0, 171), []uint64{0, 1, 4, 167}) || len(j.Hours(2, 4)) != 0 {
		t.Fatal("credited a gap")
	}
	page, err := j.Pending(0, 171)
	if err != nil || len(page.Records) != 2 || page.Records[1].Hour != 1 || !page.ShapeOK() {
		t.Fatal("page origin", err)
	}
	if page.Validate(gen, 3600, receiver, 0, 171) == nil {
		t.Fatal("fabricated proof paid")
	}
	p := page.Clone()
	if p.Digest() != page.Digest() {
		t.Fatal("clone")
	}
	p.Records[0].Proof[70]++
	p.Bundles[0][0][100]++
	if p.Digest() == page.Digest() || page.Records[0].Proof[70] != 0 || page.Bundles[0][0][100] != 9 {
		t.Fatal("clone aliases original")
	}
	if _, e := Open(dir, strings.Repeat("b", 64), 3600, op, receiver); e == nil {
		t.Fatal("different genesis opened journal")
	}
	if j.Release(167, 171) == nil {
		t.Fatal("removed pending proof")
	}
	j = restart()
	name := j.weekFile(170)
	buf, e := os.ReadFile(name)
	if e != nil {
		t.Fatal(e)
	}
	if err = os.WriteFile(name, buf[:len(buf)-1], 0600); err != nil {
		t.Fatal(err)
	}
	if _, e = Open(dir, gen, 3600, op, receiver); e == nil {
		t.Fatal("truncated page accepted")
	}
	if err = os.WriteFile(name, buf, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "wallet.enc"), []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = restart().ReleaseConsumed(168, 171); err != nil || !restart().Has(170) {
		t.Fatal("destroyed a possible future receipt", err)
	}
	if err = restart().ReleaseConsumed(170, 170); err != nil || !restart().Has(170) {
		t.Fatal("destroyed an open boundary", err)
	}
	if err = restart().ReleaseConsumed(170, 171); err != nil {
		t.Fatal(err)
	}
	files, e := os.ReadDir(dir)
	if e != nil || len(files) != 1 || files[0].Name() != "wallet.enc" {
		t.Fatal("unsafe cleanup", files, e)
	}
}
func TestJournalAnnualLimit(t *testing.T) {
	const hours = 366*24 + 1
	maxSize := hours*entrySize + (hours/week+2)*32 + maxChains*8192
	if maxSize+launchdisk.Size >= 10000000 {
		t.Fatal(maxSize)
	}
	t.Log("leap year worst-case journal bytes", maxSize)
}
