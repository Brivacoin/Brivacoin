package peercontact

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPublicIntroductionsRequireSeparateConsent(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	gen := strings.Repeat("3", 64)
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, 32))
	private := testRecord(t, 8, gen, now)
	if _, err := EncodeHints([]Record{private}, gen, now); err == nil {
		t.Fatal("private record republished")
	}
	r, err := SignHint(key, gen, private.Hostname, now)
	if err != nil || r.Verify(gen, now) == nil {
		t.Fatal("public and private contacts interchangeable", err)
	}
	raw, err := EncodeHints([]Record{r}, gen, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeHints(raw, gen, now.Add(364*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeHints(raw, gen, now.Add(HintLifetime)); err == nil {
		t.Fatal("accepted expired hint")
	}
	if _, err := DecodeHints(raw, strings.Repeat("b", 64), now); err == nil {
		t.Fatal("accepted another chain")
	}
	for _, tampered := range [][]byte{
		bytes.Replace(raw, []byte(private.Hostname), []byte("192.168.0.1"), 1),
		bytes.Replace(raw, []byte(private.Hostname), []byte(testRecord(t, 9, gen, now).Hostname), 1),
		bytes.Replace(raw, []byte("{"), []byte(`{"version":1,`), 1),
		bytes.Replace(raw, []byte("{"), []byte(`{"validator":true,`), 1),
		make([]byte, MaxHintsBytes+1),
	} {
		if _, err := DecodeHints(tampered, gen, now); err == nil {
			t.Fatal("accepted modified introduction")
		}
	}
	if _, err := EncodeHints([]Record{r, r}, gen, now); err == nil {
		t.Fatal("duplicate introduction")
	}
}

func TestPublicIntroductionIsScopedToLocalDialing(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	gen := strings.Repeat("a", 64)
	var set []Record
	for i := 1; i <= 2; i++ {
		key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{byte(i)}, 32))
		r, err := SignHint(key, gen, testRecord(t, byte(i), gen, now).Hostname, now.Add(time.Duration(i-2)*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		set = append(set, r)
	}
	raw, err := EncodeHints(set, gen, now)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, HintsFile), raw, 0600); err != nil {
		t.Fatal(err)
	}
	b, err := Open(filepath.Join(dir, "wallet-contacts.json"), gen)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.List(now)) != 0 || len(b.Routes(now)) != 2 {
		t.Fatal("public introduction leaked into gossip or did not load")
	}
	when := now.Add(HintLifetime - time.Minute)
	x, err := LiveHints(raw, gen, when)
	if err != nil || len(x) != 1 || x[0].PeerID != set[1].PeerID || len(b.Routes(when)) != 1 {
		t.Fatal("individual expiry", err)
	}
	if _, err := DecodeHints(raw, gen, when); err == nil {
		t.Fatal("packer accepted stale introductions")
	}
	if len(b.Routes(now.Add(HintLifetime))) != 0 {
		t.Fatal("stale routes retained")
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	fresh, err := Sign(key, gen, testRecord(t, 7, gen, now).Hostname, now)
	if err != nil || b.Put(fresh, now) != nil {
		t.Fatal("fresh contact rejected", err)
	}
	if r := b.Routes(now); len(r) != 2 || r[0].Hostname != fresh.Hostname {
		t.Fatal("stale route won over fresh introduction")
	}
}
