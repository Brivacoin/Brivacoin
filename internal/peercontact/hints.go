package peercontact

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"brivacoin.local/ibr/internal/onion"
)

// Public introductions are opted into explicitly. A forwarded seven-day
// contact cannot be turned into a distributable bootstrap address. Even a
// signed hint never establishes a voting right or changes the chain genesis.
const (
	HintsFile     = "brivacoin-peers.json"
	MaxHintsBytes = 32 << 10
	MaxHints      = 16
	HintLifetime  = 365 * 24 * time.Hour
)

func hintMessage(r Record) []byte {
	r.Signature = nil
	raw, _ := json.Marshal(r)
	return append([]byte("IBR/v1/public-rendezvous\x00"), raw...)
}

func SignHint(key ed25519.PrivateKey, genesis, hostname string, now time.Time) (Record, error) {
	r, err := Sign(key, genesis, hostname, now)
	if err != nil {
		return Record{}, err
	}
	r.ExpiresAt = now.Add(HintLifetime).Unix()
	r.Signature = ed25519.Sign(key, hintMessage(r))
	return r, nil
}

func verifyHint(r Record, genesis string, now time.Time) error {
	if !validGenesis(genesis) || r.Genesis != genesis || !onion.ValidHost(r.Hostname) || len(r.PeerID) > 100 ||
		len(r.PublicKey) != ed25519.PublicKeySize || len(r.Signature) != ed25519.SignatureSize {
		return errors.New("invalid public peer identity or network")
	}
	if r.IssuedAt <= 0 || r.IssuedAt > now.Add(30*time.Second).Unix() || r.ExpiresAt != r.IssuedAt+int64(HintLifetime/time.Second) || r.ExpiresAt <= now.Unix() {
		return errors.New("expired or invalid public peer lifetime")
	}
	id, err := keyID(r.PublicKey)
	if err != nil || id != r.PeerID || !ed25519.Verify(r.PublicKey, hintMessage(r), r.Signature) {
		return errors.New("invalid public peer signature")
	}
	return nil
}

func checkHints(records []Record, genesis string, now time.Time) error {
	if len(records) == 0 || len(records) > MaxHints {
		return errors.New("expected 1 to 16 public peer introductions")
	}
	seen := map[string]bool{}
	for _, r := range records {
		if err := verifyHint(r, genesis, now); err != nil {
			return err
		}
		if seen[r.PeerID] || seen[r.Hostname] {
			return errors.New("duplicate public peer")
		}
		seen[r.PeerID], seen[r.Hostname] = true, true
	}
	return nil
}

func EncodeHints(records []Record, genesis string, now time.Time) ([]byte, error) {
	if err := checkHints(records, genesis, now); err != nil {
		return nil, err
	}
	wire, err := json.MarshalIndent(disk{Version: 1, Genesis: genesis, Records: records}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(wire, '\n'), nil
}

func DecodeHints(raw []byte, genesis string, now time.Time) ([]Record, error) {
	return decodeHints(raw, genesis, now, false)
}

func decodeHints(raw []byte, genesis string, now time.Time, ignoreExpired bool) ([]Record, error) {
	var d disk
	if len(raw) == 0 || len(raw) > MaxHintsBytes || json.Unmarshal(raw, &d) != nil ||
		d.Version != 1 || d.Genesis != genesis {
		return nil, errors.New("invalid public peer list or network")
	}
	canonical, err := json.Marshal(d)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return nil, errors.New("unexpected or duplicate public peer fields")
	}
	if ignoreExpired && len(d.Records) <= MaxHints {
		active := d.Records[:0]
		for _, r := range d.Records {
			if r.ExpiresAt > now.Unix() {
				active = append(active, r)
			}
		}
		d.Records = active
	}
	if err := checkHints(d.Records, genesis, now); err != nil {
		return nil, err
	}
	return d.Records, nil
}

// LiveHints permits one volunteer's introduction to expire without making all
// the others unreachable. Packaging uses strict DecodeHints and refuses stale
// exports. At runtime a file never authorizes a dial without a valid signature.
func LiveHints(raw []byte, genesis string, now time.Time) ([]Record, error) {
	return decodeHints(raw, genesis, now, true)
}

// Routes supplements the expiring contact book with opt-in bootstrap addresses.
// The contact exchange uses List and does not gossip the longer lived records.
// Prefer live gossip when both sources name the same peer.
func (b *Book) Routes(now time.Time) []Record {
	list := b.List(now)
	if len(b.hints) == 0 {
		return list
	}
	seen := make(map[string]bool, len(list))
	for _, r := range list {
		seen[r.PeerID] = true
	}
	for _, r := range b.hints {
		if !seen[r.PeerID] && r.ExpiresAt > now.Unix() && r.IssuedAt <= now.Add(30*time.Second).Unix() {
			list = append(list, clone(r))
		}
	}
	return list
}
