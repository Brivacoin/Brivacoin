package chainnet

import (
	"context"
	"sync"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"github.com/libp2p/go-libp2p/core/peer"
)

// These are routing hints only. Every response is still authenticated in
// committeeRoster. An observer cannot push a known signer out of the sample.
type peerWindow struct {
	mu     sync.Mutex
	seats  map[uint16]peer.ID
	cursor int
}

func (w *peerWindow) remember(index uint16, raw string) {
	id, err := peer.Decode(raw)
	if err != nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seats == nil {
		w.seats = make(map[uint16]peer.ID)
	}
	w.seats[index] = id
}
func (w *peerWindow) sample(live []peer.ID, limit, seats int, connected func(peer.ID) bool) []member {
	if len(live) == 0 || limit <= 0 {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	limit = min(limit, len(live))
	out := make([]member, 0, limit)
	known := make(map[peer.ID]bool, len(w.seats))
	// Only check the previously authenticated seats by ID. Don't scan
	// every live link to find them on each control request.
	for i, id := range w.seats {
		// A recovery can shrink the roster abruptly. Stale hints must
		// never consume the entire window and prevent discovery.
		if int(i) >= seats {
			delete(w.seats, i)
			continue
		}
		if !known[id] && connected(id) {
			known[id] = true
			out = append(out, member{id: id.String()})
			if len(out) == limit {
				return out
			}
		}
	}
	for i := 0; i < len(live) && len(out) < limit; i++ {
		j := w.cursor % len(live)
		w.cursor = (j + 1) % len(live)
		if !known[live[j]] {
			out = append(out, member{id: live[j].String()})
		}
	}
	return out
}

// Dissemination is best effort after the certificate is durably applied.
// Leave slow observers time to receive it outside the coordination lock, and
// bound the number of overlapping broadcasts. Lagging peers can pull history.
func (s *Service) announceCertificate(ctx context.Context, b ledger.Block) {
	targets := s.connectedCandidates()
	if b.Rotation != nil {
		// A terminal founder commit must reach every successor even when
		// discovery normally samples only a bounded page of observers.
		seen := map[string]bool{}
		for _, m := range targets {
			seen[m.id] = true
		}
		for _, c := range b.Rotation.Candidates {
			if !seen[c.PeerID] && c.PeerID != s.Node.ID() {
				targets = append(targets, member{id: c.PeerID})
			}
		}
	}
	if len(targets) == 0 {
		return
	}
	s.mu.Lock()
	if s.closed || s.broadcasts >= 2 && b.Rotation == nil {
		s.mu.Unlock()
		return
	}
	s.broadcasts++
	s.wg.Add(1)
	s.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer s.wg.Done()
		defer close(done)
		defer func() { s.mu.Lock(); s.broadcasts--; s.mu.Unlock() }()
		send, cancel := context.WithTimeout(s.ctx, 4*time.Second)
		defer cancel()
		for range s.committeeFanout(send, targets, request{Method: "committee-commit", Certified: &b}) {
		}
	}()
	timer := time.NewTimer(350 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-done:
	case <-ctx.Done():
	case <-timer.C:
	}
}
