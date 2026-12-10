package p2p

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// The caller selects a primary or supplemental holder. Query only that holder,
// including after a route change. A previous canceled window can briefly leave
// the host's bounded read slots occupied. Retry on the same route and account
// for overlapping offsets once, without announcing the hash to other peers.
func (n *Node) FetchPuzzlePiece(ctx context.Context, hash string, holder Replica, onBytes func(int)) ([]byte, error) {
	if !validHash(hash) || holder.PeerID == "" || holder.PeerID == n.ID() {
		return nil, errors.New("invalid puzzle holder or hash")
	}
	var last error
	reported := 0
	for _, delay := range []time.Duration{0, 125 * time.Millisecond, 450 * time.Millisecond} {
		if delay > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		offset := 0
		piece, err := n.fetchOneProgress(ctx, hash, holder.PeerID, func(size int) {
			offset += size
			if offset > reported && onBytes != nil {
				onBytes(offset - reported)
			}
			reported = max(reported, offset)
		})
		if err == nil {
			return piece, nil
		}
		last = err
	}
	return nil, fmt.Errorf("a required puzzle host is unavailable; retry when all hosts are connected: %w", last)
}
