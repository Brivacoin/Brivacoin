package chainnet

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

const maxPageBlocks = 16

// The usual one-block probe also works with the previous client. After seeing
// a missing block, fetch bounded pages to avoid one Tor round trip per block.
func (s *Service) committeePage(height uint64) response {
	var out response
	bytes := 0
	for i := 1; i <= maxPageBlocks; i++ {
		b, ok := s.Ledger.BlockAt(height + uint64(i))
		if !ok {
			break
		}
		data, err := json.Marshal(b)
		if err != nil {
			return response{Error: "cannot encode ledger block"}
		}
		bytes += len(data)
		if bytes > 384<<10 && i > 1 {
			break
		}
		out.Blocks = append(out.Blocks, b)
	}
	return out
}

func (s *Service) catchUpFrom(ctx context.Context, source string, limit int) (int, error) {
	count := 0
	for count < limit {
		head := s.Ledger.Totals()
		r, err := s.call(ctx, source, request{Method: "block-page", Height: head.Height, ParentHash: head.Tip})
		if err != nil && err.Error() == "unknown ledger method" {
			n, e := s.syncBlocks(ctx, source, limit-count)
			return count + n, e
		}
		if err != nil {
			return count, err
		}
		if len(r.Blocks) == 0 {
			return count, nil
		}
		if len(r.Blocks) > maxPageBlocks {
			return count, errors.New("excessive ledger page")
		}
		for i, b := range r.Blocks {
			if b.Height != head.Height+uint64(i)+1 {
				return count, errors.New("unexpected block page height")
			}
			if count >= limit {
				break
			}
			if err := ctx.Err(); err != nil {
				return count, err
			}
			if err := s.applyCertificate(b); err != nil {
				return count, err
			}
			count++
		}
	}
	return count, errors.New("synchronization limit reached; resume next poll")
}

// One unresponsive route must not serialize all live routes behind its RPC
// timeout. Probe only connected replicas with the exact same parent and never
// apply a remote head until the ordinary ledger certificate checks pass.
func (s *Service) syncCommittee(ctx context.Context) (int, error) {
	// Only serialize pulls. Incoming certified commits can advance the
	// ledger while a slow transport waits for a response. applyCertificate
	// checks duplicate heights, conflicts and parent before publication.
	s.pullMu.Lock()
	defer s.pullMu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	peers := s.connectedCandidates()
	last := errors.New("waiting for a connected ledger replica")
	for len(peers) > 0 {
		size := min(4, len(peers))
		batch := peers[:size]
		peers = peers[size:]
		group, stop := context.WithTimeout(ctx, 8*time.Second)
		head := s.Ledger.Totals()
		replies := s.committeeFanout(group, batch, request{Method: "blocks", Height: head.Height, ParentHash: head.Tip})
		reached := false
		var grace *time.Timer
		for item := range replies {
			if item.err != nil {
				last = item.err
				continue
			}
			if len(item.answer.Blocks) == 0 {
				if !reached {
					reached = true
					// A responsive mirror can be slightly behind a second healthy peer.
					// Allow its in-flight response before discarding stuck sockets.
					grace = time.AfterFunc(350*time.Millisecond, stop)
				}
				continue
			}
			if len(item.answer.Blocks) != 1 {
				last = errors.New("unexpected block batch size")
				continue
			}
			if item.answer.Blocks[0].Height != head.Height+1 {
				last = errors.New("unexpected block height")
				continue
			}
			if err := s.applyCertificate(item.answer.Blocks[0]); err != nil {
				last = err
				continue
			}
			if grace != nil {
				grace.Stop()
			}
			stop()
			n, err := s.catchUpFrom(ctx, item.target.id, 255)
			return 1 + n, err
		}
		if grace != nil {
			grace.Stop()
		}
		stop()
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if reached {
			return 0, nil
		}
	}
	return 0, last
}
