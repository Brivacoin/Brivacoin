package app

import (
	"context"
	"slices"
	"time"

	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/rewards"
)

// Reconcile local catalog and proof assignments on the owner's return. One
// durable signed revision covers a bounded batch of already stored replicas.
func (s *Service) adoptStandby(ctx context.Context, f *fileRecord, peers map[string]repairPeer) (bool, error) {
	if len(f.Lease.StandbyPeers) != 1 {
		return false, nil
	}
	host := f.Lease.StandbyPeers[0]
	p := peers[host]
	if !p.online || p.wallet == "" || p.wallet == f.Lease.Owner() {
		return false, nil
	}
	var missing []int
	for i, place := range f.Placements {
		if !slices.ContainsFunc(place.Replicas, func(r p2p.Replica) bool { return r.PeerID == host }) {
			missing = append(missing, i)
		}
	}
	if len(missing) == 0 {
		return false, nil
	}
	lookup, stop := context.WithTimeout(ctx, 5*time.Second)
	known := s.rpc.StandbyCopies(lookup, host, f.Lease.ID)
	stop()
	if len(known) == 0 {
		return false, nil
	}
	assignments := map[string]rewards.Assignment{}
	for _, a := range f.Lease.Assignments {
		assignments[a.Hash] = a
	}
	next := f.Lease
	next.Assignments = slices.Clone(next.Assignments)
	locations := slices.Clone(f.Placements)
	count := 0
	for _, i := range missing {
		loc := &locations[i]
		a, ok := assignments[loc.Hash]
		if !ok || !known[loc.Hash] {
			continue
		}
		bytes, err := s.node.ReadReplica(ctx, host, loc.Hash)
		if err != nil || uint32(len(bytes)) != a.Size || proof.MerkleRoot(bytes) != a.Root {
			break
		}
		a.PeerID, a.Address, a.Addresses = host, p.wallet, nil
		next.Assignments = append(next.Assignments, a)
		loc.Replicas = append(slices.Clone(loc.Replicas), p2p.Replica{PeerID: host})
		loc.Copies = len(loc.Replicas)
		count++
		if count >= 8 {
			break
		}
	}
	if count == 0 {
		return false, ctx.Err()
	}
	next.Revision++
	if err := next.Sign(s.cfg.Network.Ledger, s.wallet); err != nil {
		return false, err
	}
	f.Lease, f.Placements, f.RevisionPending = next, locations, true
	if err := s.storeRecord(*f); err != nil {
		return false, err
	}
	s.submitRevision(ctx, f)
	return true, nil
}
