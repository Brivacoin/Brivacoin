package peercontact

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha3"
	"encoding/base32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testRecord(t *testing.T, index byte, genesis string, now time.Time) Record {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{index}, ed25519.SeedSize))
	onionKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{255 - index}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	hash := sha3.New256()
	hash.Write([]byte(".onion checksum"))
	hash.Write(onionKey)
	hash.Write([]byte{3})
	wire := append(append([]byte{}, onionKey...), hash.Sum(nil)[:2]...)
	host := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(append(wire, 3))) + ".onion"
	record, err := Sign(key, genesis, host, now)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func TestSignedContactScopeLifetimeAndRotation(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	gen := strings.Repeat("a", 64)
	first := testRecord(t, 1, gen, now)
	second := testRecord(t, 2, gen, now)
	for _, mutate := range []func(*Record){
		func(r *Record) { r.Genesis = strings.Repeat("b", 64) },
		func(r *Record) { r.PeerID = second.PeerID },
		func(r *Record) { r.Hostname = second.Hostname },
		func(r *Record) { r.Hostname = "127.0.0.1" },
		func(r *Record) { r.ExpiresAt++ },
		func(r *Record) { r.Signature[0] ^= 1 },
	} {
		tampered := clone(first)
		mutate(&tampered)
		if tampered.Verify(gen, now) == nil {
			t.Fatal("tampered or cross-network contact accepted")
		}
	}
	if first.Verify(gen, now.Add(Lifetime)) == nil || first.Verify(gen, now.Add(-31*time.Second)) == nil || first.Verify(gen, now.Add(Lifetime-time.Second)) != nil {
		t.Fatal("incorrect lifetime boundary")
	}
	b, err := Open(filepath.Join(t.TempDir(), "contacts.json"), gen)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []Record{first, second} {
		if err := b.Put(r, now); err != nil {
			t.Fatal(err)
		}
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	later := now.Add(time.Second)
	rotated, err := Sign(key, gen, second.Hostname, later)
	if err != nil || b.Put(rotated, later) != nil || b.Put(first, later) != nil {
		t.Fatal("could not update or replay known record")
	}
	reopened, err := Open(b.path, gen)
	if err != nil {
		t.Fatal(err)
	}
	list := reopened.List(later)
	if len(list) != 2 || list[0].PeerID != rotated.PeerID || list[0].Hostname != rotated.Hostname || len(reopened.List(later.Add(Lifetime))) != 0 {
		t.Fatal("did not retain latest contact after restart")
	}
	list[0].Signature[0] ^= 1
	if reopened.List(later)[0].Verify(gen, later) != nil {
		t.Fatal("caller mutated contact book through a returned record")
	}
	other, err := Open(b.path, strings.Repeat("c", 64))
	if err != nil || len(other.List(now)) != 0 {
		t.Fatal("contact hints leaked across networks")
	}
}

func TestSignedContactCacheIsBoundedAndDurable(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	gen := strings.Repeat("d", 64)
	path := filepath.Join(t.TempDir(), "contacts.json")
	b, err := Open(path, gen)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxRecords+3; i++ {
		at := now.Add(time.Duration(i-MaxRecords-3) * time.Second)
		if err := b.Put(testRecord(t, byte(i), gen, at), now); err != nil {
			t.Fatal(err)
		}
	}
	list := b.List(now)
	if len(list) != MaxRecords || list[0].IssuedAt != now.Add(-time.Second).Unix() {
		t.Fatal("bounded cache did not keep freshest peers")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := b.Put(testRecord(t, 99, gen, now), now); err == nil || b.List(now)[0].IssuedAt != list[0].IssuedAt {
		t.Fatal("failed persistence partially updated memory")
	}
}
