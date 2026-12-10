package repair

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	"brivacoin.local/ibr/pkg/p2p"
	"github.com/libp2p/go-libp2p/core/peer"
)

type Placement struct {
	Hash     string        `json:"hash"`
	Copies   int           `json:"copies"`
	Replicas []p2p.Replica `json:"replicas"`
}

type Report struct {
	Checked  int      `json:"checked"`
	Offline  []string `json:"offline"`
	Repaired int      `json:"repaired"`
	Degraded []string `json:"degraded"`
	Errors   []string `json:"errors"`
}

// Transport keeps the repair policy independently testable. *p2p.Node implements
// it using real Noise/TLS streams and acknowledged vault commits.
type Transport interface {
	Remember([]p2p.Replica) error
	Probe(context.Context, string) error
	Discover(context.Context) ([]peer.AddrInfo, error)
	Fetch(context.Context, string, []p2p.Replica) ([]byte, error)
	Put(context.Context, string, []byte) (p2p.Replica, error)
}

type Manager struct {
	Tracker      *Tracker
	ProbeTimeout time.Duration
}

// Check probes holders and returns an updated copy of placements. Callers must
// atomically persist both the encrypted owner manifest and Tracker after a run.
// Existing references are retained unless a replacement has acknowledged the
// exact ciphertext, so failed repairs never erase the last recovery hints.
// The original client (or a separately authorized repair agent) must be online.
func (m *Manager) Check(ctx context.Context, node Transport, placements []Placement, now time.Time) ([]Placement, Report, error) {
	var report Report
	if m.Tracker == nil || node == nil {
		return nil, report, errors.New("repair requires tracker and transport")
	}
	if len(placements) > 100000 {
		return nil, report, errors.New("too many placements")
	}
	probeTimeout := m.ProbeTimeout
	if probeTimeout <= 0 {
		probeTimeout = 3 * time.Second
	}
	updated := make([]Placement, len(placements))
	unique := make(map[string]bool)
	for i, p := range placements {
		b, err := hex.DecodeString(p.Hash)
		if err != nil || len(b) != sha256.Size || hex.EncodeToString(b) != p.Hash || p.Copies < 1 || p.Copies > 4 || len(p.Replicas) == 0 || len(p.Replicas) > p.Copies {
			return nil, report, errors.New("invalid shard placement")
		}
		seen := make(map[string]bool)
		for _, r := range p.Replicas {
			if _, e := peer.Decode(r.PeerID); e != nil || seen[r.PeerID] {
				return nil, report, errors.New("invalid or duplicate replica")
			}
			seen[r.PeerID] = true
			unique[r.PeerID] = true
		}
		if err = node.Remember(p.Replicas); err != nil {
			return nil, report, err
		}
		updated[i] = p
		updated[i].Replicas = append([]p2p.Replica(nil), p.Replicas...)
	}
	if len(unique) > maxTrackedPeers {
		return nil, report, errors.New("too many holders")
	}
	ids := make([]string, 0, len(unique))
	for id := range unique {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	online := make(map[string]bool, len(ids))
	for _, id := range ids {
		if ctx.Err() != nil {
			return updated, report, ctx.Err()
		}
		pctx, cancel := context.WithTimeout(ctx, probeTimeout)
		err := node.Probe(pctx, id)
		cancel()
		if ctx.Err() != nil {
			return updated, report, ctx.Err()
		}
		if e := m.Tracker.Observe(id, err == nil, now); e != nil {
			return updated, report, e
		}
		online[id] = err == nil
		report.Checked++
		if err != nil {
			report.Offline = append(report.Offline, id)
		}
	}
	var candidates []peer.AddrInfo
	discovered := false
	for i, p := range updated {
		var replace []int
		for j, r := range p.Replicas {
			if m.Tracker.Eligible(r.PeerID, now) {
				replace = append(replace, j)
			}
		}
		missing := p.Copies - len(p.Replicas)
		if len(replace) == 0 && missing == 0 {
			continue
		}
		if !discovered {
			var err error
			candidates, err = node.Discover(ctx)
			discovered = true
			if err != nil {
				return updated, report, fmt.Errorf("repair discovery: %w", err)
			}
		}
		var survivors []p2p.Replica
		for _, r := range p.Replicas {
			if online[r.PeerID] {
				survivors = append(survivors, r)
			}
		}
		if len(survivors) == 0 {
			report.Degraded = append(report.Degraded, p.Hash)
			report.Errors = append(report.Errors, "no observed-online surviving copy for "+p.Hash)
			continue
		}
		data, err := node.Fetch(ctx, p.Hash, survivors)
		if err != nil {
			report.Degraded = append(report.Degraded, p.Hash)
			report.Errors = append(report.Errors, "surviving copy unavailable for "+p.Hash)
			continue
		}
		h := sha256.Sum256(data)
		if hex.EncodeToString(h[:]) != p.Hash {
			return updated, report, errors.New("repair source returned wrong ciphertext hash")
		}
		seen := make(map[string]bool)
		for _, r := range p.Replicas {
			seen[r.PeerID] = true
		}
		needed := len(replace) + missing
		done := 0
		for _, candidate := range candidates {
			id := candidate.ID.String()
			if seen[id] {
				continue
			}
			if ctx.Err() != nil {
				return updated, report, ctx.Err()
			}
			replica, e := node.Put(ctx, id, data)
			if e != nil {
				continue
			}
			if replica.PeerID != id {
				return updated, report, errors.New("repair acknowledgement identity mismatch")
			}
			seen[id] = true
			if done < len(replace) {
				updated[i].Replicas[replace[done]] = replica
			} else {
				updated[i].Replicas = append(updated[i].Replicas, replica)
			}
			done++
			report.Repaired++
			if done == needed {
				break
			}
		}
		if done < needed {
			report.Degraded = append(report.Degraded, p.Hash)
			report.Errors = append(report.Errors, "insufficient authorized replacement hosts for "+p.Hash)
		}
	}
	return updated, report, nil
}
