// Package parcel provides recipient-specific encrypted, signed direct delivery.
// It has no network, filesystem, wallet-seed, or monetary side effects.
package parcel

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"brivacoin.local/ibr/pkg/policy"
)

const MaxAttachment = policy.MaxAttachmentBytes
const MaxPayload = MaxAttachment + MaxText + 255
const MaxText = 16 << 10
const MaxContact = 8192
const version = 1

// Contact is signed by the wallet key. It binds a separate X25519 public key
// and peer routing hints to one exact genesis. Verify the wallet fingerprint
// with the intended recipient over a trusted channel before paying.
type Contact struct {
	Version       int      `json:"version"`
	Genesis       string   `json:"genesis"`
	PeerID        string   `json:"peer_id"`
	Addresses     []string `json:"addresses,omitempty"`
	PublicKey     []byte   `json:"public_key"`
	EncryptionKey []byte   `json:"encryption_key"`
	Signature     []byte   `json:"signature"`
}

func validHash(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func (c Contact) signingBytes() []byte {
	c.Signature = nil
	b, _ := json.Marshal(c)
	return append([]byte("IBR/v5/contact\x00"), b...)
}
func (c Contact) Verify(genesis string) error {
	if c.Version != version || !validHash(genesis) || c.Genesis != genesis || len(c.PeerID) == 0 || len(c.PeerID) > 128 || len(c.Addresses) > 8 || len(c.PublicKey) != 32 || len(c.EncryptionKey) != 32 || len(c.Signature) != 64 {
		return errors.New("invalid contact or wrong network")
	}
	for _, a := range c.Addresses {
		if len(a) == 0 || len(a) > 512 {
			return errors.New("invalid contact route")
		}
	}
	if _, e := ecdh.X25519().NewPublicKey(c.EncryptionKey); e != nil {
		return errors.New("invalid contact encryption key")
	}
	if !ed25519.Verify(c.PublicKey, c.signingBytes(), c.Signature) {
		return errors.New("invalid contact signature")
	}
	return nil
}
func NewContact(genesis, peerID string, addresses []string, public []byte, key *ecdh.PrivateKey, sign func([]byte) []byte) (Contact, error) {
	if key == nil || sign == nil {
		return Contact{}, errors.New("missing contact keys")
	}
	c := Contact{Version: version, Genesis: genesis, PeerID: peerID, Addresses: append([]string(nil), addresses...), PublicKey: append([]byte(nil), public...), EncryptionKey: key.PublicKey().Bytes()}
	c.Signature = sign(c.signingBytes())
	return c, c.Verify(genesis)
}
func (c Contact) Encode() (string, error) {
	if e := c.Verify(c.Genesis); e != nil {
		return "", e
	}
	b, e := json.Marshal(c)
	if e != nil {
		return "", e
	}
	s := "ibrcontact1:" + base64.RawURLEncoding.EncodeToString(b)
	if len(s) > MaxContact {
		return "", errors.New("contact too large")
	}
	return s, nil
}
func DecodeContact(s, genesis string) (Contact, error) {
	var c Contact
	if len(s) > MaxContact || !strings.HasPrefix(s, "ibrcontact1:") {
		return c, errors.New("invalid contact code")
	}
	b, e := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, "ibrcontact1:"))
	if e != nil {
		return c, e
	}
	if e = decodeExact(b, &c); e != nil {
		return c, e
	}
	return c, c.Verify(genesis)
}

// Header is authenticated as AES-GCM associated data, then the complete packet
// is signed by the sender. Only payload fields (text, filename, bytes) are secret.
type Header struct {
	Custodians []string `json:"custodians,omitempty"`
	Version    int      `json:"version"`
	Genesis    string   `json:"genesis"`
	Sender     []byte   `json:"sender"`
	Recipient  []byte   `json:"recipient"`
	Ephemeral  []byte   `json:"ephemeral"`
	Nonce      []byte   `json:"nonce"`
}
type Packet struct {
	Header     Header `json:"header"`
	Ciphertext []byte `json:"ciphertext"`
	Signature  []byte `json:"signature"`
}
type Payload struct {
	Text string
	Name string
	File []byte
}

// EstimatedWireBytes includes base64 expansion, authentication fields, and
// room for two libp2p IDs. The vault enforces the exact sealed size on receipt.
func (p Payload) EstimatedWireBytes() int {
	plain := 8 + len(p.Text) + len(p.Name) + len(p.File)
	return base64.StdEncoding.EncodedLen(plain+16) + 1500
}
func (p Payload) validate() error {
	if !utf8.ValidString(p.Text) || !utf8.ValidString(p.Name) || len(p.Text) > MaxText || len(p.Name) > 255 || len(p.File) > MaxAttachment || len(p.Text)+len(p.Name)+len(p.File) > MaxPayload {
		return errors.New("parcel content exceeds limits")
	}
	if strings.ContainsAny(p.Name, "/\\:\x00\r\n") || p.Name == "." || p.Name == ".." || p.Name != "" && strings.TrimSpace(p.Name) != p.Name {
		return errors.New("unsafe attachment name")
	}
	if p.Name != "" {
		if strings.HasSuffix(p.Name, ".") || strings.ContainsAny(p.Name, "<>\"|?*") {
			return errors.New("unsafe attachment name")
		}
		for _, r := range p.Name {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
				return errors.New("unsafe attachment name")
			}
		}
		stem := strings.ToUpper(strings.TrimSpace(strings.SplitN(p.Name, ".", 2)[0]))
		if stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" || len(stem) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) && stem[3] >= '1' && stem[3] <= '9' {
			return errors.New("reserved attachment name")
		}
	}
	if len(p.File) > 0 && p.Name == "" || p.Text == "" && p.Name == "" {
		return errors.New("empty parcel or missing attachment name")
	}
	return nil
}
func encodePayload(p Payload) ([]byte, error) {
	if e := p.validate(); e != nil {
		return nil, e
	}
	b := make([]byte, 8+len(p.Text)+len(p.Name)+len(p.File))
	binary.BigEndian.PutUint32(b[:4], uint32(len(p.Text)))
	binary.BigEndian.PutUint32(b[4:8], uint32(len(p.Name)))
	copy(b[8:], p.Text)
	copy(b[8+len(p.Text):], p.Name)
	copy(b[8+len(p.Text)+len(p.Name):], p.File)
	return b, nil
}
func decodePayload(b []byte) (Payload, error) {
	if len(b) < 8 || len(b) > MaxPayload+8 {
		return Payload{}, errors.New("invalid payload length")
	}
	a, n := uint64(binary.BigEndian.Uint32(b[:4])), uint64(binary.BigEndian.Uint32(b[4:8]))
	if a+n > uint64(len(b)-8) {
		return Payload{}, errors.New("invalid payload fields")
	}
	p := Payload{Text: string(b[8 : 8+a]), Name: string(b[8+a : 8+a+n]), File: append([]byte(nil), b[8+a+n:]...)}
	return p, p.validate()
}
func (h Header) aad() []byte {
	b, _ := json.Marshal(h)
	return append([]byte("IBR/v5/parcel-aad\x00"), b...)
}
func (p Packet) signingBytes() []byte {
	p.Signature = nil
	b, _ := json.Marshal(p)
	return append([]byte("IBR/v5/parcel-signature\x00"), b...)
}
func (p Packet) Validate(genesis string) error {
	h := p.Header
	if h.Version != version || !validHash(genesis) || h.Genesis != genesis || len(h.Sender) != 32 || len(h.Recipient) != 32 || len(h.Ephemeral) != 32 || len(h.Nonce) != 12 || len(p.Ciphertext) < 24 || len(p.Ciphertext) > MaxPayload+24 || len(p.Signature) != 64 {
		return errors.New("invalid parcel header or size")
	}
	if len(h.Custodians) > 2 {
		return errors.New("too many mailbox hosts")
	}
	for i, host := range h.Custodians {
		if len(host) == 0 || len(host) > 128 || (i > 0 && host == h.Custodians[0]) {
			return errors.New("invalid mailbox host")
		}
	}
	if !ed25519.Verify(h.Sender, p.signingBytes(), p.Signature) {
		return errors.New("invalid sender signature")
	}
	return nil
}

// RFC 5869 extract and single-block expand with domain-separated context.
func gcm(shared, aad []byte) (cipher.AEAD, error) {
	salt := sha256.Sum256(aad)
	m := hmac.New(sha256.New, salt[:])
	m.Write(shared)
	prk := m.Sum(nil)
	defer clear(prk)
	m = hmac.New(sha256.New, prk)
	m.Write([]byte("IBR/v5/parcel/AES-256-GCM\x01"))
	key := m.Sum(nil)
	defer clear(key)
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCM(block)
}
func Seal(c Contact, sender []byte, sign func([]byte) []byte, p Payload) ([]byte, error) {
	return SealForHosts(c, sender, sign, p, nil)
}
func SealForHosts(c Contact, sender []byte, sign func([]byte) []byte, p Payload, hosts []string) ([]byte, error) {
	if e := c.Verify(c.Genesis); e != nil {
		return nil, e
	}
	if len(sender) != 32 || sign == nil {
		return nil, errors.New("missing sender identity")
	}
	plain, e := encodePayload(p)
	if e != nil {
		return nil, e
	}
	defer clear(plain)
	ep, e := ecdh.X25519().GenerateKey(rand.Reader)
	if e != nil {
		return nil, e
	}
	pub, e := ecdh.X25519().NewPublicKey(c.EncryptionKey)
	if e != nil {
		return nil, e
	}
	shared, e := ep.ECDH(pub)
	if e != nil {
		return nil, e
	}
	defer clear(shared)
	h := Header{Custodians: append([]string(nil), hosts...), Version: version, Genesis: c.Genesis, Sender: append([]byte(nil), sender...), Recipient: append([]byte(nil), c.PublicKey...), Ephemeral: ep.PublicKey().Bytes(), Nonce: make([]byte, 12)}
	if _, e = io.ReadFull(rand.Reader, h.Nonce); e != nil {
		return nil, e
	}
	aead, e := gcm(shared, h.aad())
	if e != nil {
		return nil, e
	}
	packet := Packet{Header: h, Ciphertext: aead.Seal(nil, h.Nonce, plain, h.aad())}
	packet.Signature = sign(packet.signingBytes())
	if e = packet.Validate(c.Genesis); e != nil {
		return nil, e
	}
	b, e := json.Marshal(packet)
	if e != nil {
		return nil, e
	}
	if uint64(len(b)) > policy.MaxParcelWire {
		return nil, errors.New("encoded parcel exceeds wire limit")
	}
	return b, nil
}
func Parse(raw []byte, genesis string) (Packet, error) {
	var p Packet
	if uint64(len(raw)) > policy.MaxParcelWire || len(raw) == 0 {
		return p, errors.New("invalid parcel size")
	}
	if e := decodeExact(raw, &p); e != nil {
		return p, e
	}
	return p, p.Validate(genesis)
}
func Open(raw []byte, genesis string, recipient []byte, key *ecdh.PrivateKey) (Payload, error) {
	p, e := Parse(raw, genesis)
	if e != nil {
		return Payload{}, e
	}
	if key == nil || !bytes.Equal(recipient, p.Header.Recipient) {
		return Payload{}, errors.New("parcel is not for this wallet")
	}
	ep, e := ecdh.X25519().NewPublicKey(p.Header.Ephemeral)
	if e != nil {
		return Payload{}, e
	}
	shared, e := key.ECDH(ep)
	if e != nil {
		return Payload{}, e
	}
	defer clear(shared)
	aead, e := gcm(shared, p.Header.aad())
	if e != nil {
		return Payload{}, e
	}
	plain, e := aead.Open(nil, p.Header.Nonce, p.Ciphertext, p.Header.aad())
	if e != nil {
		return Payload{}, errors.New("parcel authentication failed")
	}
	defer clear(plain)
	return decodePayload(plain)
}
func Commitment(raw []byte) string { h := sha256.Sum256(raw); return hex.EncodeToString(h[:]) }

// Exact JSON rejects duplicate fields, extra whitespace, unknown fields and
// trailing input by requiring the canonical struct encoding emitted by Seal.
func decodeExact(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing data")
	}
	again, e := json.Marshal(v)
	if e != nil || !bytes.Equal(b, again) {
		return errors.New("noncanonical parcel encoding")
	}
	return nil
}
