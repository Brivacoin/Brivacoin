package parcel

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
)

const genesis = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func identity(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, *ecdh.PrivateKey) {
	t.Helper()
	p, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	x, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return p, k, x
}
func signer(k ed25519.PrivateKey) func([]byte) []byte {
	return func(b []byte) []byte { return ed25519.Sign(k, b) }
}
func TestRecipientOnlyAndTamper(t *testing.T) {
	a, ak, _ := identity(t)
	b, bk, bx := identity(t)
	third, _, tx := identity(t)
	c, e := NewContact(genesis, "peer-test", nil, b, bx, signer(bk))
	if e != nil {
		t.Fatal(e)
	}
	code, e := c.Encode()
	if e != nil {
		t.Fatal(e)
	}
	c, e = DecodeContact(code, genesis)
	if e != nil {
		t.Fatal(e)
	}
	p := Payload{"Private message", "private.jpg", []byte("secret photo content")}
	raw, e := Seal(c, a, signer(ak), p)
	if e != nil {
		t.Fatal(e)
	}
	for _, secret := range []string{p.Text, p.Name, string(p.File)} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatal("plaintext in envelope")
		}
	}
	got, e := Open(raw, genesis, b, bx)
	if e != nil || got.Text != p.Text || got.Name != p.Name || !bytes.Equal(got.File, p.File) {
		t.Fatal("round trip failed", e)
	}
	if _, e = Open(raw, genesis, third, tx); e == nil {
		t.Fatal("other wallet accepted")
	}
	if _, e = Open(raw, genesis, b, tx); e == nil {
		t.Fatal("wrong private key accepted")
	}
	if _, e = Open(raw, strings.Repeat("a", 64), b, bx); e == nil {
		t.Fatal("wrong genesis accepted")
	}
	parsed, e := Parse(raw, genesis)
	if e != nil {
		t.Fatal(e)
	}
	parsed.Ciphertext[0] ^= 1
	bad, _ := json.Marshal(parsed)
	if _, e = Open(bad, genesis, b, bx); e == nil {
		t.Fatal("tampering accepted")
	}
	if _, e = Parse(append(raw, ' '), genesis); e == nil {
		t.Fatal("noncanonical envelope accepted")
	}
	other, e := Seal(c, a, signer(ak), p)
	if e != nil || bytes.Equal(raw, other) || Commitment(raw) == Commitment(other) {
		t.Fatal("repeat encryption not randomized")
	}
	c.EncryptionKey[0] ^= 1
	if e = c.Verify(genesis); e == nil {
		t.Fatal("modified contact key accepted")
	}
}
func TestBoundsAndAttachments(t *testing.T) {
	a, ak, _ := identity(t)
	b, bk, bx := identity(t)
	c, e := NewContact(genesis, "peer", nil, b, bx, signer(bk))
	if e != nil {
		t.Fatal(e)
	}
	p := Payload{Name: "x", File: make([]byte, MaxAttachment)}
	raw, e := Seal(c, a, signer(ak), p)
	if e != nil {
		t.Fatal(e)
	}
	got, e := Open(raw, genesis, b, bx)
	if e != nil || !bytes.Equal(p.File, got.File) {
		t.Fatal("max size failed", e)
	}
	for _, p := range []Payload{{}, {Name: "../x", File: []byte{1}}, {Name: "a/b"}, {Name: "a\\b"}, {Name: "x", File: make([]byte, MaxAttachment+1)}, {Text: strings.Repeat("x", MaxText+1)}, {Name: "\x00x"}} {
		if _, e := Seal(c, a, signer(ak), p); e == nil {
			t.Fatal("invalid payload accepted")
		}
	}
	for _, p := range []Payload{{Text: "short"}, {Name: "empty.txt"}} {
		raw, e = Seal(c, a, signer(ak), p)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = Open(raw, genesis, b, bx); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = DecodeContact(strings.Repeat("x", MaxContact+1), genesis); e == nil {
		t.Fatal("oversized contact accepted")
	}
}
