package launchproof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/launchdisk"
	"brivacoin.local/ibr/pkg/launchstamp"
	"brivacoin.local/ibr/pkg/wallet"
)

// A single worker owns the journal. Atomic replacement touches only the
// current week. A checksummed envelope also binds the wallet and chain.
// External evidence is always revalidated independently during settlement.
const (
	week      = 168
	entrySize = 8 + proofSize
	maxChains = 128
)

type Journal struct {
	dir, genesis, recipient string
	operator                []byte
	start                   int64
	points                  map[uint64][]byte
	hours                   []uint64
	certs                   map[[32]byte][]byte
}

func (j *Journal) weekFile(n uint64) string {
	return filepath.Join(j.dir, fmt.Sprintf("utc-%09d.ibr", n/week))
}
func (j *Journal) certFile(id [32]byte) string {
	return filepath.Join(j.dir, fmt.Sprintf("tsa-%x.ibr", id))
}
func (j *Journal) checksum(b []byte) []byte {
	h := sha256.New()
	h.Write([]byte("IBR/launch/journal/v1\x00"))
	h.Write([]byte(j.genesis))
	h.Write(j.operator)
	h.Write([]byte(j.recipient))
	h.Write(b)
	return h.Sum(nil)
}
func Open(dir, genesis string, start int64, operator []byte, recipient string) (*Journal, error) {
	if _, err := boundary(start, 0); err != nil || len(genesis) != 64 || len(operator) != ed25519.PublicKeySize || !wallet.ValidateAddress(recipient) {
		return nil, errProof
	}
	if err := localfs.PrivateDir(dir); err != nil {
		return nil, err
	}
	j := &Journal{dir: dir, genesis: genesis, start: start, operator: bytes.Clone(operator), recipient: recipient, points: make(map[uint64][]byte), certs: make(map[[32]byte][]byte)}
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		name := f.Name()
		if !strings.HasSuffix(name, ".ibr") {
			continue
		}
		path := filepath.Join(dir, name)
		switch {
		case strings.HasPrefix(name, "tsa-"):
			b, e := localfs.Read(path, launchstamp.MaxBundleSize)
			if e != nil {
				return nil, e
			}
			id := sha256.Sum256(b)
			if len(b) == 0 || path != j.certFile(id) || len(j.certs) >= maxChains {
				return nil, errProof
			}
			j.certs[id] = b
		case strings.HasPrefix(name, "utc-"):
			raw, e := localfs.Read(path, week*entrySize+32)
			if e != nil {
				return nil, e
			}
			if len(raw) <= 32 || (len(raw)-32)%entrySize != 0 || !bytes.Equal(raw[:32], j.checksum(raw[32:])) {
				return nil, errProof
			}
			for b := raw[32:]; len(b) > 0; b = b[entrySize:] {
				n := binary.BigEndian.Uint64(b)
				if _, e = boundary(start, n); e != nil || path != j.weekFile(n) || j.Has(n) {
					return nil, errProof
				}
				j.hours = append(j.hours, n)
				j.points[n] = b[8:entrySize:entrySize]
			}
		}
	}
	sort.Slice(j.hours, func(a, b int) bool { return j.hours[a] < j.hours[b] })
	for _, n := range j.hours {
		if j.certs[[32]byte(j.points[n][:32])] == nil {
			return nil, errProof
		}
	}
	return j, nil
}
func (j *Journal) Has(n uint64) bool { return j.points[n] != nil }
func (j *Journal) Prepare() error    { return launchdisk.Prepare(j.dir, j.genesis, j.operator) }
func (j *Journal) store(n uint64, proof, bundle []byte) error {
	if len(proof) != proofSize || len(bundle) == 0 || len(bundle) > launchstamp.MaxBundleSize || len(j.hours) > 0 && j.hours[len(j.hours)-1] >= n {
		return errProof
	}
	id := sha256.Sum256(bundle)
	if id != [32]byte(proof[:32]) {
		return errProof
	}
	if j.certs[id] == nil {
		if len(j.certs) >= maxChains {
			return errProof
		}
		if err := localfs.WriteNew(j.certFile(id), bundle); err != nil {
			return err
		}
		j.certs[id] = bytes.Clone(bundle)
	}
	b := make([]byte, 0, week*entrySize)
	for h := n - n%week; h < n; h++ {
		if old := j.points[h]; old != nil {
			b = binary.BigEndian.AppendUint64(b, h)
			b = append(b, old...)
		}
	}
	b = binary.BigEndian.AppendUint64(b, n)
	b = append(b, proof...)
	if err := localfs.AtomicWrite(j.weekFile(n), append(j.checksum(b), b...)); err != nil {
		return err
	}
	j.hours = append(j.hours, n)
	j.points[n] = bytes.Clone(proof)
	return nil
}

// Hours returns only pairs of adjacent boundaries. An isolated timestamp
// never counts as a full hour. The upper limit is the certified cutoff.
func (j *Journal) Hours(next, cutoff uint64) []uint64 {
	var out []uint64
	for _, n := range j.hours {
		if n >= next && n < cutoff && j.Has(n+1) {
			out = append(out, n)
		}
	}
	return out
}
func (j *Journal) Pending(next, cutoff uint64) (Page, error) {
	hours := j.Hours(next, cutoff)
	if len(hours) == 0 {
		return Page{}, nil
	}
	first := hours[0]
	p := Page{Operator: bytes.Clone(j.operator), Recipient: j.recipient, Start: bytes.Clone(j.points[first])}
	used := map[[32]byte]bool{}
	add := func(proof []byte) bool {
		id := [32]byte(proof[:32])
		if used[id] {
			return true
		}
		if len(used) >= maxCerts {
			return false
		}
		used[id] = true
		var chunks [][]byte
		for b := j.certs[id]; len(b) > 0; {
			size := min(certChunk, len(b))
			chunks = append(chunks, bytes.Clone(b[:size]))
			b = b[size:]
		}
		p.Bundles = append(p.Bundles, chunks)
		return true
	}
	add(p.Start)
	for _, n := range hours {
		if n != first+uint64(len(p.Records)) || len(p.Records) == PageHours || !add(j.points[n+1]) {
			break
		}
		p.Records = append(p.Records, Record{Hour: n, Proof: bytes.Clone(j.points[n+1])})
	}
	if !p.ShapeOK() {
		return Page{}, errProof
	}
	return p, nil
}

// Call only with a cursor from an applied, persisted quorum certificate.
// Keep all temporary evidence if any eligible hour is still awaiting a vote.
func (j *Journal) Release(next, cutoff uint64) error {
	if len(j.Hours(next, cutoff)) != 0 {
		return errProof
	}
	if err := launchdisk.Release(j.dir, j.genesis, j.operator); err != nil {
		return err
	}
	remove := func(name string) error {
		if err := os.Remove(name); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	var last string
	for _, n := range j.hours {
		name := j.weekFile(n)
		if name != last {
			if err := remove(name); err != nil {
				return err
			}
			last = name
		}
	}
	for id := range j.certs {
		if err := remove(j.certFile(id)); err != nil {
			return err
		}
	}
	j.hours = nil
	clear(j.points)
	clear(j.certs)
	return nil
}

// ReleaseConsumed removes a reconciled gap only after the chain advances
// past its last boundary. A newer checkpoint may still open the next hour,
// even if no complete record is currently pending. Never prune it early.
func (j *Journal) ReleaseConsumed(next, cutoff uint64) error {
	if len(j.hours) == 0 {
		return nil
	}
	last := j.hours[len(j.hours)-1]
	if last >= cutoff || last > next {
		return nil
	}
	return j.Release(next, cutoff)
}
