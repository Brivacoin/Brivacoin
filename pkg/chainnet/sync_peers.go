package chainnet

import (
	"bytes"
	"context"
	"errors"
	"time"
)

// SyncAvailable restores already-committed blocks from connected replicas if
// the signing node is offline. Submission and block production still require
// the configured validator. The background worker invokes this method on followers.
func (s *Service) SyncAvailable(ctx context.Context, authority string) (int, error) {
	if s.Ledger.Config().IsCommittee() {
		return s.syncCommittee(ctx)
	}
	if authority == s.Node.ID() {
		return 0, nil
	}
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

	const maxMirrors = 4
	const maxBlocks = 256
	sources := make([]string, 0, maxMirrors+1)
	authorityConnected := false
	for _, connected := range s.Node.Host().Network().Peers() {
		id := connected.String()
		if id == authority {
			authorityConnected = true
		} else if len(sources) < maxMirrors {
			sources = append(sources, id)
		}
	}
	if authorityConnected {
		sources = append([]string{authority}, sources...)
	} else {
		sources = append(sources, authority)
	}

	total := 0
	contacted := false
	var lastErr error
	for _, source := range sources {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		// Bound an unreachable dial without limiting the duration of transfers
		// after the peer has demonstrated a binding to this genesis.
		dial, cancel := context.WithTimeout(ctx, 4*time.Second)
		identity, err := s.GetIdentity(dial, source)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		if source == authority && !bytes.Equal(identity.PublicKey, s.Ledger.Config().ValidatorPublicKey) {
			lastErr = errors.New("peer wallet differs from the genesis validator")
			continue
		}
		fetch, cancel := context.WithTimeout(ctx, 12*time.Second)
		n, err := s.syncBlocks(fetch, source, maxBlocks-total)
		cancel()
		total += n
		if total >= maxBlocks {
			return total, errors.New("sync batch limit reached; resume on next poll")
		}
		if err != nil {
			lastErr = err
			continue
		}
		contacted = true
		if source == authority {
			return total, nil
		}
		// A mirror may be behind another peer, including when it reports no
		// blocks. Try the other candidates while the caller's budget permits.
	}
	if contacted {
		return total, nil
	}
	return total, lastErr
}
