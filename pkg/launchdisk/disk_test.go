package launchdisk

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func inputs() ([]byte, []byte) {
	b := make([]byte, 48)
	for i := range b {
		b[i] = byte(i)
	}
	return bytes.Clone(b[:32]), b
}

func TestDiskVectorRestartAndRelease(t *testing.T) {
	op, c := inputs()
	dir := filepath.Join(t.TempDir(), "launch")
	path := filepath.Join(dir, name)
	if err := Prepare(dir, "genesis", op); err != nil {
		t.Fatal(err)
	}
	orig, err := os.Lstat(path)
	if err != nil || orig.Size() != Size {
		t.Fatal(orig, err)
	}
	if err := Prepare(dir, "genesis", op); err != nil {
		t.Fatal(err)
	}
	again, err := os.Lstat(path)
	if err != nil || !os.SameFile(orig, again) || !orig.ModTime().Equal(again.ModTime()) {
		t.Fatal("dataset was rewritten", err)
	}
	digest, err := Sample(dir, "genesis", op, c)
	// Reference derived independently with Python hashlib SHA-256 and SHAKE-256.
	if err != nil || hex.EncodeToString(digest[:]) != "d0ff7c4c37660f6b96cc0ef52c26b523b5c1488eeb9f96245d6da99247480178" {
		t.Fatalf("%x %v", digest, err)
	}
	otherOp := bytes.Repeat([]byte{1}, 32)
	for _, bad := range []struct {
		g              string
		key, challenge []byte
	}{
		{"other", op, c}, {"genesis", otherOp, c}, {"genesis", op, c[1:]},
	} {
		got, err := Expected(bad.g, bad.key, bad.challenge)
		if err != nil || got == digest {
			t.Fatal("binding", bad.g, err)
		}
	}
	if Prepare(dir, "other", op) == nil || Release(dir, "genesis", otherOp) == nil {
		t.Fatal("wrong identity accepted")
	}
	user := filepath.Join(dir, "vault.dat")
	if err := os.WriteFile(user, []byte("personal"), 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := Release(dir, "genesis", op); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("test bytes not released")
	}
	if b, err := os.ReadFile(user); err != nil || string(b) != "personal" {
		t.Fatal("user file changed", err)
	}
}

func TestDiskRefusesCorruption(t *testing.T) {
	op, c := inputs()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if _, err := Sample(dir, "genesis", op, c); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	b[123*pageSize+127] ^= 1
	for _, damage := range [][]byte{b, b[:Size-1], append(b, 1), []byte("do not touch")} {
		if err := os.WriteFile(path, damage, 0600); err != nil {
			t.Fatal(err)
		}
		_, err := Sample(dir, "genesis", op, c)
		if err == nil || Prepare(dir, "genesis", op) == nil || Release(dir, "genesis", op) == nil {
			t.Fatal("accepted damaged data", len(damage))
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, damage) {
			t.Fatal("changed damaged data", err)
		}
	}
}

func TestDiskRefusesSymlink(t *testing.T) {
	op, c := inputs()
	dir := t.TempDir()
	other := t.TempDir()
	if err := Prepare(other, "genesis", op); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(other, name), filepath.Join(dir, name)); err != nil {
		t.Skip("symlinks unavailable", err)
	}
	_, err := Sample(dir, "genesis", op, c)
	if err == nil || Release(dir, "genesis", op) == nil {
		t.Fatal("symlink accepted")
	}
	if _, err := os.Lstat(filepath.Join(other, name)); err != nil {
		t.Fatal(err)
	}
}

func TestDiskBounds(t *testing.T) {
	dir := t.TempDir()
	op, c := inputs()
	for _, bad := range []struct {
		g              string
		key, challenge []byte
	}{
		{"", op, c}, {string(make([]byte, 257)), op, c}, {"g", op[1:], c}, {"g", op, nil}, {"g", op, c[:31]}, {"g", op, make([]byte, 129)},
	} {
		if _, err := Expected(bad.g, bad.key, bad.challenge); err == nil {
			t.Fatal("invalid arguments accepted")
		}
		if _, err := Sample(dir, bad.g, bad.key, bad.challenge); err == nil {
			t.Fatal("invalid sample accepted")
		}
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("unexpected writes", files, err)
	}
}

func TestDiskMultipleStarters(t *testing.T) {
	dir := t.TempDir()
	op, c := inputs()
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if _, err := Sample(dir, "genesis", op, c); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal("leftovers", files, err)
	}
}

func TestDiskYear(t *testing.T) {
	dir := t.TempDir()
	op, _ := inputs()
	seed, _ := seedFor("genesis", op)
	var seen [Size / pageSize]bool
	var prev [32]byte
	const hours = 365 * 24
	for hour := range hours {
		var encoded [8]byte
		binary.BigEndian.PutUint64(encoded[:], uint64(hour))
		challenge := sha256.Sum256(encoded[:])
		if hour == hours/2 {
			if err := Prepare(dir, "genesis", op); err != nil {
				t.Fatal(err)
			}
		}
		got, err := Sample(dir, "genesis", op, challenge[:])
		if err != nil {
			t.Fatal(hour, err)
		}
		want, err := Expected("genesis", op, challenge[:])
		if err != nil || want != got || got == prev {
			t.Fatal(hour, err)
		}
		prev = got
		for _, i := range selection(seed, challenge[:]) {
			seen[i] = true
		}
	}
	for i, ok := range seen {
		if !ok {
			t.Fatal("unsampled page", i)
		}
	}
	t.Logf("%d simulated hours, %d distinct pages reached, %d bytes reserved, %d bytes read in samples", hours, len(seen), Size, hours*samples*pageSize)
}
