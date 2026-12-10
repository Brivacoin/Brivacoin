package app

import (
	"context"
	"errors"
	"slices"
	"time"

	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/proof"
	"github.com/libp2p/go-libp2p/core/peer"
)

// A host offers space by opening its vault. It pulls one authorized bucket
// at a time, so the original uploader need not maintain a session, distribute
// keys, or sign a second payment. Already confirmed pieces survive restarts.
func (s *Service) spreadLoop(ctx context.Context) {
	defer s.wg.Done()
	cursor := ""
	runPeriodic(ctx, 15*time.Second, func() {
		if s.node.Peers() == 0 || !s.spreadIdle() {
			return
		}
		attempt, stop := context.WithTimeout(ctx, 2*time.Minute)
		defer stop()
		cursor = s.spreadRound(attempt, cursor)
	})
}
func (s *Service) spreadIdle() bool {
	if s.vault == nil || s.node.FreeStorageSlots() == 0 || s.bulk.priority.BulkWindow(maxBulk) < maxBulk {
		return false
	}
	s.bulk.mu.Lock()
	defer s.bulk.mu.Unlock()
	return len(s.bulk.current) == 0
}

// Neither a strict local preference nor the owner's requested private route
// may be widened by an automatic retry.
func spreadRoute(owner, local string) string {
	if !validFileMode(owner) || !validFileMode(local) {
		return ""
	}
	if local == "auto" {
		return owner
	}
	if owner == "auto" || owner == local {
		return local
	}
	return ""
}

func (s *Service) spreadRound(ctx context.Context, after string) string {
	if !s.spreadIdle() {
		return after
	}
	j, ok := s.rpc.NextSpread(ctx, after)
	if !ok {
		return j.ID
	}
	route := spreadRoute(j.Route, s.fileRoute.current())
	if route == "" {
		return j.ID
	}
	ctx = p2p.WithFileRoute(ctx, route)
	missing := 0
	for _, a := range j.Parts {
		if !s.vault.HasLease(a.Hash, j.ID) {
			missing++
		}
	}
	if missing == 0 || uint64(missing) > s.node.FreeStorageSlots() {
		return j.ID
	}
	saved := 0
	for _, a := range j.Parts {
		if ctx.Err() != nil || !s.spreadIdle() || route != spreadRoute(j.Route, s.fileRoute.current()) {
			break
		}
		if s.vault.HasLease(a.Hash, j.ID) {
			continue
		}
		read, stop := context.WithTimeout(ctx, 60*time.Second)
		data, err := s.node.ReadReplica(read, a.PeerID, a.Hash)
		stop()
		if err != nil || uint32(len(data)) != a.Size || proof.MerkleRoot(data) != a.Root {
			continue
		}
		if err = s.rpc.StoreSpread(ctx, j, data); err != nil {
			break
		}
		saved++
		if saved >= 8 {
			break
		}
	}
	if saved > 0 {
		s.log("Automatic distribution saved verified encrypted pieces in the reserved vault.")
	}
	return j.ID
}

// A supplemental location is only a hint. Try currently connected holders
// first, never broadcast the piece hash, and account overlapping reads once.
func (s *Service) fetchAssigned(ctx context.Context, hash string, reps []p2p.Replica, progress func(int)) ([]byte, error) {
	if len(reps) == 0 || len(reps) > policy.MaxShardCopies {
		return nil, errors.New("missing or excessive piece holders")
	}
	if len(reps) == 1 {
		return s.node.FetchPuzzlePiece(ctx, hash, reps[0], progress)
	}
	var live, cold []p2p.Replica
	for _, r := range reps {
		id, err := peer.Decode(r.PeerID)
		if err != nil {
			continue
		}
		if len(s.node.Host().Network().ConnsToPeer(id)) > 0 {
			live = append(live, r)
		} else {
			cold = append(cold, r)
		}
	}
	last := errors.New("no authorized piece holder available")
	reported := 0
	for _, r := range append(live, cold...) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		offset := 0
		data, err := s.node.FetchPuzzlePiece(ctx, hash, r, func(n int) {
			offset += n
			if offset > reported && progress != nil {
				progress(offset - reported)
			}
			reported = max(reported, offset)
		})
		if err == nil {
			return data, nil
		}
		last = err
	}
	return nil, last
}

func (s *Service) addSpreadHints(ctx context.Context, id string, byHash map[string][]p2p.Replica) {
	lookup, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	for _, a := range s.rpc.SpreadLocations(lookup, id) {
		list := byHash[a.Hash]
		if len(list) == 0 || len(list) >= policy.MaxShardCopies || slices.ContainsFunc(list, func(r p2p.Replica) bool { return r.PeerID == a.PeerID }) {
			continue
		}
		byHash[a.Hash] = append(slices.Clone(list), p2p.Replica{PeerID: a.PeerID})
	}
}
