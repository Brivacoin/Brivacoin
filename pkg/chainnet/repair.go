package chainnet

import (
	"context"
	"errors"

	"brivacoin.local/ibr/pkg/rewards"
)

func (s *Service) repairLocations(req request, remote string) response {
	identity := req.RepairIdentity
	if s.Engine == nil || !canonicalID(req.RepairLeaseID) || identity == nil ||
		!identity.Verify(remote, GenesisID(s.Ledger.Config())) {
		return response{Error: "invalid repair location request"}
	}
	if s.Ledger.Config().IsCommittee() {
		if s.committeeVoter() == nil {
			return response{Error: "standby unavailable"}
		}
		evidence, ok := s.Engine.LeaseEvidence(req.RepairLeaseID)
		if !ok || evidence.Initial == nil || evidence.Initial.Owner() != identity.Address() || len(evidence.Initial.StandbyPeers) != 1 || evidence.Initial.StandbyPeers[0] != s.Node.ID() {
			return response{Error: "standby unavailable"}
		}
		var holders []rewards.Assignment
		for _, a := range evidence.Initial.Assignments {
			if s.Node.HasLeaseReplica(a.Hash, req.RepairLeaseID) {
				holders = append(holders, rewards.Assignment{Hash: a.Hash, PeerID: s.Node.ID()})
			}
		}
		return response{Accepted: req.RepairLeaseID, RepairLocations: holders}
	}
	locations, err := s.Engine.RepairLocations(identity.Address(), req.RepairLeaseID)
	if err != nil {
		return response{Error: "repair locations unavailable"}
	}
	return response{RepairLocations: locations}
}

// Only the wallet which signed the contract may request its updated locations.
// If a coordinator is unavailable the owner can still use its recovery catalog.
func (s *Service) RepairLocations(ctx context.Context, authority, lease string) ([]rewards.Assignment, error) {
	if !canonicalID(lease) {
		return nil, errors.New("invalid lease id")
	}
	if err := s.verifyAuthority(ctx, authority); err != nil {
		return nil, err
	}
	identity, err := s.GetIdentity(ctx, s.Node.ID())
	if err != nil {
		return nil, err
	}
	resp, err := s.call(ctx, authority, request{
		Method: "repair-locations", RepairLeaseID: lease, RepairIdentity: &identity,
	})
	if err != nil {
		return nil, err
	}
	if len(resp.RepairLocations) > rewards.MaxAssignments {
		return nil, errors.New("repair reply exceeds bounds")
	}
	return resp.RepairLocations, nil
}

// StandbyCopies is only a hint. The owner must also independently verify the
// ciphertext before committing each placement to its signed catalog.
func (s *Service) StandbyCopies(ctx context.Context, host, id string) map[string]bool {
	if !canonicalID(id) || !s.Ledger.Config().IsCommittee() {
		return nil
	}
	identity := s.localIdentity()
	r, err := s.call(ctx, host, request{Method: "repair-locations", RepairLeaseID: id, RepairIdentity: &identity})
	if err != nil || r.Accepted != id || len(r.RepairLocations) > rewards.MaxAssignments {
		return nil
	}
	found := map[string]bool{}
	for _, a := range r.RepairLocations {
		if a.PeerID != host || !canonicalID(a.Hash) {
			return nil
		}
		found[a.Hash] = true
	}
	return found
}
