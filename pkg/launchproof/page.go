// Package launchproof binds each end of an elapsed UTC hour to a quicknet
// challenge, an operator signature and a separately signed timestamp.
// It proves sampled activity. It cannot prove continuous reachability.
package launchproof

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"time"

	"brivacoin.local/ibr/pkg/launchbeacon"
	"brivacoin.local/ibr/pkg/launchdisk"
	"brivacoin.local/ibr/pkg/launchstamp"
	"brivacoin.local/ibr/pkg/wallet"
)

const (
	Window    = 5 * time.Minute
	PageHours = 96
	certChunk = 3000
	maxCerts  = 4
	beaconEnd = 32 + launchbeacon.SignatureSize
	signEnd   = beaconEnd + ed25519.SignatureSize
	proofSize = signEnd + launchstamp.ReceiptSize
)

var errProof = errors.New("invalid launch evidence")

type Record struct {
	Hour  uint64 `json:"hour"`
	Proof []byte `json:"end"`
}

// Each record reuses the preceding boundary as its start. A missed
// checkpoint creates a gap, never a credit. A new page can follow a gap.
type Page struct {
	Operator  []byte     `json:"operator,omitempty"`
	Recipient string     `json:"recipient,omitempty"`
	Bundles   [][][]byte `json:"certificates,omitempty"`
	Start     []byte     `json:"start,omitempty"`
	Records   []Record   `json:"hours,omitempty"`
}

func (p Page) Empty() bool {
	return len(p.Operator) == 0 && p.Recipient == "" && len(p.Bundles) == 0 && len(p.Start) == 0 && len(p.Records) == 0
}
func (p Page) Clone() Page {
	p.Operator = bytes.Clone(p.Operator)
	p.Start = bytes.Clone(p.Start)
	if p.Bundles != nil {
		bs := make([][][]byte, len(p.Bundles))
		for i, b := range p.Bundles {
			for _, part := range b {
				bs[i] = append(bs[i], bytes.Clone(part))
			}
		}
		p.Bundles = bs
	}
	p.Records = append([]Record(nil), p.Records...)
	for i := range p.Records {
		p.Records[i].Proof = bytes.Clone(p.Records[i].Proof)
	}
	return p
}
func (p Page) Digest() [32]byte { b, _ := json.Marshal(p); return sha256.Sum256(b) }
func (p Page) ShapeOK() bool {
	if p.Empty() {
		return true
	}
	if len(p.Operator) != ed25519.PublicKeySize || !wallet.ValidateAddress(p.Recipient) || len(p.Records) < 1 || len(p.Records) > PageHours || len(p.Bundles) < 1 || len(p.Bundles) > maxCerts || len(p.Start) != proofSize {
		return false
	}
	for _, b := range p.Bundles {
		if len(b) == 0 || len(b) > 3 {
			return false
		}
		total := 0
		for i, v := range b {
			if len(v) < 1 || len(v) > certChunk || i+1 < len(b) && len(v) != certChunk {
				return false
			}
			total += len(v)
		}
		if total > launchstamp.MaxBundleSize {
			return false
		}
	}
	for _, r := range p.Records {
		if len(r.Proof) != proofSize {
			return false
		}
	}
	return true
}
func boundary(start int64, n uint64) (time.Time, error) {
	if start <= 0 || start%3600 != 0 || n >= uint64((math.MaxInt64-start)/3600) {
		return time.Time{}, errProof
	}
	return time.Unix(start+int64(n)*3600, 0).UTC(), nil
}
func payload(genesis string, operator []byte, recipient string, n uint64, beacon []byte, sample [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("IBR/launch/utc-boundary/v1\x00"))
	h.Write([]byte(genesis))
	h.Write(operator)
	h.Write([]byte(recipient))
	h.Write(binary.BigEndian.AppendUint64(nil, n))
	h.Write(beacon)
	h.Write(sample[:])
	return [32]byte(h.Sum(nil))
}
func imprint(msg [32]byte, signature []byte) [32]byte {
	return sha256.Sum256(append(msg[:], signature...))
}

func checkPoint(genesis string, start int64, operator []byte, recipient string, n uint64, proof, bundle []byte) error {
	t, err := boundary(start, n)
	if err != nil || len(proof) != proofSize || len(operator) != ed25519.PublicKeySize || !wallet.ValidateAddress(recipient) || [32]byte(proof[:32]) != sha256.Sum256(bundle) {
		return errProof
	}
	beacon, sig := proof[32:beaconEnd], proof[beaconEnd:signEnd]
	sample, err := launchdisk.Expected(genesis, operator, beacon)
	if err != nil {
		return err
	}
	msg := payload(genesis, operator, recipient, n, beacon, sample)
	if !ed25519.Verify(operator, msg[:], sig) {
		return errProof
	}
	issued, err := launchstamp.Verify(imprint(msg, sig), proof[signEnd:], bundle)
	if err != nil {
		return err
	}
	if issued.Before(t) || !issued.Before(t.Add(Window)) {
		return errors.New("launch timestamp outside UTC window")
	}
	return launchbeacon.Verify(launchbeacon.Round(t), beacon)
}

func (p Page) Validate(genesis string, start int64, operator string, next, cutoff uint64) error {
	if !p.ShapeOK() || p.Empty() || wallet.AddressFromPublicKey(p.Operator) != operator || p.Records[0].Hour < next {
		return errProof
	}
	certs := map[[32]byte][]byte{}
	for _, parts := range p.Bundles {
		b := bytes.Join(parts, nil)
		id := sha256.Sum256(b)
		if certs[id] != nil {
			return errProof
		}
		certs[id] = b
	}
	used := map[[32]byte]bool{}
	check := func(n uint64, proof []byte) error {
		id := [32]byte(proof[:32])
		if certs[id] == nil {
			return errProof
		}
		used[id] = true
		return checkPoint(genesis, start, p.Operator, p.Recipient, n, proof, certs[id])
	}
	n := p.Records[0].Hour
	if n >= cutoff {
		return errProof
	}
	if err := check(n, p.Start); err != nil {
		return err
	}
	for _, r := range p.Records {
		if r.Hour != n || n >= cutoff {
			return errProof
		}
		n++
		if err := check(n, r.Proof); err != nil {
			return err
		}
	}
	if len(used) != len(certs) {
		return errProof
	}
	return nil
}

// Capture signs only this network and recipient. The timestamp authority sees
// one opaque imprint. Never forward addresses, user content or secret keys.
func (j *Journal) Capture(ctx context.Context, c *http.Client, n uint64, w *wallet.Wallet) error {
	if w == nil || !bytes.Equal(w.PublicKey(), j.operator) {
		return errProof
	}
	t, err := boundary(j.start, n)
	if err != nil {
		return err
	}
	beacon, err := launchbeacon.Fetch(ctx, c, launchbeacon.Round(t))
	if err != nil {
		return err
	}
	sample, err := launchdisk.Sample(j.dir, j.genesis, j.operator, beacon)
	if err != nil {
		return err
	}
	msg := payload(j.genesis, j.operator, j.recipient, n, beacon, sample)
	sig := w.Sign(msg[:])
	receipt, bundle, err := launchstamp.Request(ctx, c, imprint(msg, sig))
	if err != nil {
		return err
	}
	id := sha256.Sum256(bundle)
	proof := append(id[:], beacon...)
	proof = append(proof, sig...)
	proof = append(proof, receipt...)
	if err = checkPoint(j.genesis, j.start, j.operator, j.recipient, n, proof, bundle); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return j.store(n, proof, bundle)
}
