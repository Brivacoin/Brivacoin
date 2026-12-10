// Package launchstamp implements a deliberately narrow RFC 3161 / CMS profile
// for Brivacoin's one-time launch. A timestamp attests existence of an imprint
// by a particular time. It does not attest continuous uptime or disk capacity.
package launchstamp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // Only for the legacy ESSCertID attribute. ESSCertIDv2 and all signatures use SHA-256.
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"mime"
	"net/http"
	"strings"
	"time"
)

const (
	// ReceiptSize is version, two Unix times, serial, nonce and RSA signature.
	ReceiptSize   = 1 + 8 + 8 + 20 + 16 + 512
	MaxBundleSize = 8192
	endpoint      = "http://timestamp.digicert.com"
	maxReply      = 32768

	// Trust only the dedicated DigiCert Trusted G4 TimeStamping RSA4096
	// SHA256 2025 CA1. SHA-256 of its DER, checked against Trusted Root G4.
	// https://knowledge.digicert.com/general-information/rfc3161-compliant-time-stamp-authority-server
	// Every peer uses this same pin. CA changes need a protocol update.
	caPin = "ca0b1554ecd901ea19dcad8749e9f2648c8d6dfcea1add9d2c2109415bb82ccd"
)

var (
	errInvalid = errors.New("invalid launch timestamp or unsupported TSA profile")
	oid256     = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidPolicy  = asn1.ObjectIdentifier{2, 16, 840, 1, 114412, 7, 1}
	oidTST     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidSigned  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
)

type imprintInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Digest    []byte
}

func message(hash [32]byte) imprintInfo {
	return imprintInfo{pkix.AlgorithmIdentifier{Algorithm: oid256, Parameters: asn1.NullRawValue}, hash[:]}
}

type query struct {
	Version int
	Message imprintInfo
	Nonce   *big.Int
	CertReq bool
}
type info struct {
	Version   int
	Policy    asn1.ObjectIdentifier
	Message   imprintInfo
	Serial    *big.Int
	Generated time.Time `asn1:"generalized"`
	Nonce     *big.Int
}
type signer struct {
	Version int
	ID      struct {
		Issuer asn1.RawValue
		Serial *big.Int
	}
	Digest    pkix.AlgorithmIdentifier
	Attrs     asn1.RawValue `asn1:"tag:0"`
	Algorithm pkix.AlgorithmIdentifier
	Signature []byte
}
type response struct {
	Status struct{ Status int }
	Token  struct {
		Kind asn1.ObjectIdentifier
		Data struct {
			Version    int
			Algorithms []pkix.AlgorithmIdentifier `asn1:"set"`
			Content    struct {
				Kind asn1.ObjectIdentifier
				Info []byte `asn1:"explicit,tag:0"`
			}
			Certs   asn1.RawValue `asn1:"tag:0"`
			Signers []signer      `asn1:"set"`
		} `asn1:"explicit,tag:0"`
	}
}

// Request sends only the SHA-256 imprint and a fresh nonce. The caller must
// supply a Tor-routed client. No default HTTP client or redirects are used.
// Returned DER bundles are identical while the TSA uses the same certificate.
func Request(ctx context.Context, client *http.Client, imprint [32]byte) ([]byte, []byte, error) {
	if client == nil || client.Transport == nil {
		return nil, nil, errors.New("launch timestamp requires an explicit transport")
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, nil, err
	}
	nonce := new(big.Int).SetBytes(raw[:])
	q, err := asn1.Marshal(query{1, message(imprint), nonce, true})
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(q))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", "application/timestamp-query")
	req.Header.Set("Accept", "application/timestamp-reply")
	h := http.Client{Transport: client.Transport, Timeout: client.Timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := h.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()
	kind, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || kind != "application/timestamp-reply" || res.StatusCode != http.StatusOK {
		return nil, nil, errors.New("timestamp provider did not return an RFC 3161 response")
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxReply+1))
	if err != nil {
		return nil, nil, err
	}
	return compact(body, imprint, nonce)
}

func compact(body []byte, imprint [32]byte, nonce *big.Int) ([]byte, []byte, error) {
	var r response
	if len(body) > maxReply {
		return nil, nil, errInvalid
	}
	rest, err := asn1.Unmarshal(body, &r)
	d := &r.Token.Data
	if err != nil || len(rest) != 0 || r.Status.Status != 0 || !r.Token.Kind.Equal(oidSigned) || d.Version != 3 ||
		len(d.Algorithms) != 1 || !d.Algorithms[0].Algorithm.Equal(oid256) || !d.Content.Kind.Equal(oidTST) || len(d.Signers) != 1 {
		return nil, nil, errInvalid
	}
	s := d.Signers[0]
	if s.Version != 1 || !s.Digest.Algorithm.Equal(oid256) || !s.Algorithm.Algorithm.Equal(oidRSA) || len(s.Signature) != 512 {
		return nil, nil, errInvalid
	}
	var t info
	rest, err = asn1.Unmarshal(d.Content.Info, &t)
	if err != nil || len(rest) != 0 || t.Serial.Sign() <= 0 || t.Serial.BitLen() > 160 || t.Nonce.Cmp(nonce) != 0 || t.Nonce.Sign() <= 0 || t.Nonce.BitLen() > 128 {
		return nil, nil, errInvalid
	}
	expected, err := asn1.Marshal(info{1, oidPolicy, message(imprint), t.Serial, t.Generated.UTC(), nonce})
	if err != nil || !bytes.Equal(expected, d.Content.Info) {
		return nil, nil, errInvalid
	}
	certs, err := x509.ParseCertificates(d.Certs.Bytes)
	if err != nil || len(certs) > 5 {
		return nil, nil, errInvalid
	}
	var leaf, issuer *x509.Certificate
	for _, c := range certs {
		if c.SerialNumber.Cmp(s.ID.Serial) == 0 && bytes.Equal(c.RawIssuer, s.ID.Issuer.FullBytes) {
			leaf = c
		}
		if pinned(c) {
			issuer = c
		}
	}
	if leaf == nil || issuer == nil {
		return nil, nil, errInvalid
	}
	bundle := append(bytes.Clone(leaf.Raw), issuer.Raw...)
	// signingTime can differ from genTime by a second. It never decides
	// eligibility. Reconstruct and compare all five signed attributes.
	var signedAt time.Time
	for b := s.Attrs.Bytes; len(b) > 0; {
		var a attribute
		b, err = asn1.Unmarshal(b, &a)
		if err != nil {
			return nil, nil, errInvalid
		}
		if a.ID.Equal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}) {
			if extra, e := asn1.Unmarshal(a.Values.Bytes, &signedAt); e != nil || len(extra) != 0 {
				return nil, nil, errInvalid
			}
		}
	}
	attrs, err := attributes(expected, leaf, signedAt.UTC())
	if err != nil || !bytes.Equal(attrs[1:], s.Attrs.FullBytes[1:]) {
		return nil, nil, errInvalid
	}
	receipt := make([]byte, ReceiptSize)
	receipt[0] = 1
	binary.BigEndian.PutUint64(receipt[1:9], uint64(t.Generated.Unix()))
	binary.BigEndian.PutUint64(receipt[9:17], uint64(signedAt.Unix()))
	t.Serial.FillBytes(receipt[17:37])
	nonce.FillBytes(receipt[37:53])
	copy(receipt[53:], s.Signature)
	if _, err = Verify(imprint, receipt, bundle); err != nil {
		return nil, nil, err
	}
	return receipt, bundle, nil
}

type attribute struct {
	ID     asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}
type certHash struct{ Hash []byte }
type signingCert struct{ Certs []certHash }

// RFC 5652 signs the complete DER SET, including its universal SET tag.
func attributes(encoded []byte, leaf *x509.Certificate, at time.Time) ([]byte, error) {
	h1 := sha1.Sum(leaf.Raw)
	h2 := sha256.Sum256(leaf.Raw)
	md := sha256.Sum256(encoded)
	var attrs []attribute
	for _, a := range []struct {
		id    asn1.ObjectIdentifier
		value any
	}{
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}, oidTST},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}, at},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}, signingCert{[]certHash{{h1[:]}}}},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}, md[:]},
		{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}, signingCert{[]certHash{{h2[:]}}}},
	} {
		v, err := asn1.Marshal(a.value)
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, attribute{a.id, asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: v}})
	}
	return asn1.MarshalWithParams(attrs, "set")
}

func pinned(c *x509.Certificate) bool {
	h := sha256.Sum256(c.Raw)
	return hex.EncodeToString(h[:]) == caPin
}

// Verify is offline and uses issuance time, never the verifier's clock or OS
// trust store. The caller must check the returned time against the exact
// challenge window. Historical verification does not perform live revocation
// lookups; compromise of the TSA requires an explicit protocol decision.
func Verify(imprint [32]byte, receipt, bundle []byte) (time.Time, error) {
	if len(receipt) != ReceiptSize || receipt[0] != 1 || len(bundle) == 0 || len(bundle) > MaxBundleSize {
		return time.Time{}, errInvalid
	}
	at := time.Unix(int64(binary.BigEndian.Uint64(receipt[1:9])), 0).UTC()
	signed := time.Unix(int64(binary.BigEndian.Uint64(receipt[9:17])), 0).UTC()
	if at.Year() < 2025 || at.Year() > 2038 || signed.Before(at.Add(-time.Minute)) || signed.After(at.Add(time.Minute)) {
		return time.Time{}, errInvalid
	}
	serial := new(big.Int).SetBytes(receipt[17:37])
	nonce := new(big.Int).SetBytes(receipt[37:53])
	if serial.Sign() == 0 || nonce.Sign() == 0 {
		return time.Time{}, errInvalid
	}
	cs, err := x509.ParseCertificates(bundle)
	if err != nil || len(cs) != 2 || !pinned(cs[1]) {
		return time.Time{}, errInvalid
	}
	leaf := cs[0]
	if !validLeaf(leaf, cs[1], at) {
		return time.Time{}, errInvalid
	}
	encoded, err := asn1.Marshal(info{1, oidPolicy, message(imprint), serial, at, nonce})
	if err != nil {
		return time.Time{}, errInvalid
	}
	attrs, err := attributes(encoded, leaf, signed)
	if err != nil || leaf.CheckSignature(x509.SHA256WithRSA, attrs, receipt[53:]) != nil {
		return time.Time{}, errInvalid
	}
	return at, nil
}

func validLeaf(leaf, issuer *x509.Certificate, at time.Time) bool {
	pub, ok := leaf.PublicKey.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() != 4096 || pub.E != 65537 || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageTimeStamping || len(leaf.UnknownExtKeyUsage) != 0 ||
		!strings.HasPrefix(leaf.Subject.CommonName, "DigiCert SHA256 RSA4096 Timestamp Responder ") {
		return false
	}
	critical := false
	for _, e := range leaf.Extensions {
		if e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}) {
			critical = e.Critical
		}
	}
	if !critical {
		return false
	}
	pool := x509.NewCertPool()
	pool.AddCert(issuer)
	_, err := leaf.Verify(x509.VerifyOptions{Roots: pool, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}})
	return err == nil
}
