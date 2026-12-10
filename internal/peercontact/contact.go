// Package peercontact remembers signed, time-limited Tor endpoints. A valid
// record is a routing hint; the libp2p handshake must still authenticate the
// advertised peer before any application stream is used.
package peercontact

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/internal/onion"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

const (
	MaxRecords = 32
	Lifetime   = 7 * 24 * time.Hour
)

type Record struct {
	Genesis   string `json:"genesis"`
	PeerID    string `json:"peer_id"`
	Hostname  string `json:"hostname"`
	IssuedAt  int64  `json:"issued_at"`
	ExpiresAt int64  `json:"expires_at"`
	PublicKey []byte `json:"public_key"`
	Signature []byte `json:"signature,omitempty"`
}

func (r Record) signingBytes() []byte {
	r.Signature = nil
	fields, _ := json.Marshal(r)
	return append([]byte("IBR/v1/participant-onion-contact\x00"), fields...)
}

func validGenesis(id string) bool {
	if len(id) != 64 {
		return false
	}
	b, err := hex.DecodeString(id)
	return err == nil && hex.EncodeToString(b) == id
}

func keyID(pub []byte) (string, error) {
	key, err := libcrypto.UnmarshalEd25519PublicKey(pub)
	if err != nil {
		return "", err
	}
	id, err := peer.IDFromPublicKey(key)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

func Sign(key ed25519.PrivateKey, genesis, hostname string, now time.Time) (Record, error) {
	if len(key) != ed25519.PrivateKeySize || !validGenesis(genesis) || !onion.ValidHost(hostname) {
		return Record{}, errors.New("invalid inputs for a participant contact")
	}
	pub := key.Public().(ed25519.PublicKey)
	id, err := keyID(pub)
	if err != nil {
		return Record{}, err
	}
	r := Record{Genesis: genesis, PeerID: id, Hostname: hostname, IssuedAt: now.Unix(), ExpiresAt: now.Add(Lifetime).Unix(), PublicKey: pub}
	r.Signature = ed25519.Sign(key, r.signingBytes())
	return r, nil
}

func (r Record) Verify(genesis string, now time.Time) error {
	if !validGenesis(genesis) || r.Genesis != genesis || !onion.ValidHost(r.Hostname) || len(r.PeerID) > 100 ||
		len(r.PublicKey) != ed25519.PublicKeySize || len(r.Signature) != ed25519.SignatureSize {
		return errors.New("invalid Tor contact identity or network")
	}
	if r.IssuedAt <= 0 || r.IssuedAt > now.Add(30*time.Second).Unix() || r.ExpiresAt != r.IssuedAt+int64(Lifetime/time.Second) || r.ExpiresAt <= now.Unix() {
		return errors.New("expired or invalid Tor contact lifetime")
	}
	id, err := keyID(r.PublicKey)
	if err != nil || id != r.PeerID || !ed25519.Verify(r.PublicKey, r.signingBytes(), r.Signature) {
		return errors.New("invalid Tor contact signature")
	}
	return nil
}

func clone(r Record) Record {
	r.PublicKey = bytes.Clone(r.PublicKey)
	r.Signature = bytes.Clone(r.Signature)
	return r
}

type Book struct {
	mu      sync.Mutex
	path    string
	genesis string
	records []Record // newest signed first, stable ordering on equal seconds
	hints   []Record // immutable bootstrap introductions, never sent as gossip
}

type disk struct {
	Version int      `json:"version"`
	Genesis string   `json:"genesis"`
	Records []Record `json:"records"`
}

func Open(path, genesis string) (*Book, error) {
	if !validGenesis(genesis) {
		return nil, errors.New("invalid contact book genesis")
	}
	book := &Book{path: path, genesis: genesis}
	if path == "" {
		return book, nil
	}
	if raw, err := localfs.Read(filepath.Join(filepath.Dir(path), HintsFile), MaxHintsBytes); err == nil {
		book.hints, _ = LiveHints(raw, genesis, time.Now())
	}
	b, err := localfs.Read(path, 32<<10)
	if os.IsNotExist(err) {
		return book, nil
	}
	if err != nil {
		return nil, err
	}
	var saved disk
	if err := json.Unmarshal(b, &saved); err != nil {
		return nil, errors.New("invalid stored peer contact book")
	}
	if saved.Version != 1 || len(saved.Records) > MaxRecords {
		return nil, errors.New("unsupported or oversized peer contact book")
	}
	if saved.Genesis != genesis {
		return book, nil
	}
	now := time.Now()
	for _, r := range saved.Records {
		if r.Verify(genesis, now) == nil {
			book.records, _ = updated(book.records, r, now)
		}
	}
	return book, nil
}

func updated(old []Record, incoming Record, now time.Time) ([]Record, bool) {
	next := make([]Record, 0, len(old)+1)
	for _, r := range old {
		if r.PeerID == incoming.PeerID {
			if r.IssuedAt >= incoming.IssuedAt {
				return old, false
			}
			continue
		}
		if r.ExpiresAt > now.Unix() {
			next = append(next, r)
		}
	}
	next = append(next, clone(incoming))
	sort.Slice(next, func(i, j int) bool {
		if next[i].IssuedAt != next[j].IssuedAt {
			return next[i].IssuedAt > next[j].IssuedAt
		}
		return next[i].PeerID < next[j].PeerID
	})
	if len(next) > MaxRecords {
		if next[MaxRecords].PeerID == incoming.PeerID {
			return old, false
		}
		next = next[:MaxRecords]
	}
	return next, true
}

func (b *Book) Put(r Record, now time.Time) error {
	if err := r.Verify(b.genesis, now); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	next, changed := updated(b.records, r, now)
	if !changed {
		return nil
	}
	if b.path != "" {
		wire, err := json.Marshal(disk{Version: 1, Genesis: b.genesis, Records: next})
		if err != nil {
			return err
		}
		if err := localfs.AtomicWrite(b.path, wire); err != nil {
			return err
		}
	}
	b.records = next
	return nil
}

func (b *Book) List(now time.Time) []Record {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Record, 0, len(b.records))
	for _, r := range b.records {
		if r.ExpiresAt > now.Unix() && r.IssuedAt <= now.Add(30*time.Second).Unix() {
			out = append(out, clone(r))
		}
	}
	return out
}
