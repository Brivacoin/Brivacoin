package chainnet

import (
	"context"
	"errors"
	"time"

	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/wallet"
)

const MaxPurgeBatch = 32
const custodyPageSize = 1024
const unknownStorageLease = "storage lease history unavailable"

type PurgeRequest struct {
	LeaseID string   `json:"lease_id"`
	Owner   string   `json:"owner"`
	Hashes  []string `json:"hashes"`
}

func storageDeletionMethod(method string) bool {
	return method == "revoke-storage" || method == "purge-storage" || method == "check-storage-purge"
}

func (s *Service) storageDeletion(ctx context.Context, req request, remote string) response {
	identity := req.RepairIdentity
	if req.Method != "check-storage-purge" && (identity == nil || !identity.Verify(remote, GenesisID(s.Ledger.Config()))) {
		return response{Error: "storage owner identity required"}
	}
	if req.Method == "revoke-storage" {
		if !s.beginCustodyChange() {
			return response{Error: "custody handover pending"}
		}
		defer s.endCustodyChange()
		if !s.authorityEngine() || req.Lease == nil {
			return response{Error: "missing storage coordinator or signed lease"}
		}
		locations, err := s.Engine.RevokeWithEvidence(identity.Address(), *req.Lease, req.Revocation)
		if errors.Is(err, rewards.ErrUnknownStorageLease) {
			return response{Error: unknownStorageLease}
		}
		if err != nil {
			return response{Error: remoteError(err)}
		}
		start := req.StorageOffset
		if start < 0 || start > len(locations) {
			return response{Error: "invalid storage custody offset"}
		}
		end := min(start+custodyPageSize, len(locations))
		return response{Accepted: req.Lease.ID, RepairLocations: locations[start:end], MoreLocations: end != len(locations)}
	}
	p := req.Purge
	if p == nil || !canonicalID(p.LeaseID) || !wallet.ValidateAddress(p.Owner) || len(p.Hashes) == 0 || len(p.Hashes) > MaxPurgeBatch {
		return response{Error: "invalid storage purge request"}
	}
	for _, hash := range p.Hashes {
		if !canonicalID(hash) {
			return response{Error: "invalid storage purge hash"}
		}
	}
	if req.Method == "check-storage-purge" {
		if !s.authorityEngine() {
			return response{Error: "storage coordinator unavailable"}
		}
		for _, hash := range p.Hashes {
			if !s.Engine.AllowPurge(p.Owner, p.LeaseID, hash, remote) {
				return response{Error: "storage purge not authorized"}
			}
		}
		return response{Accepted: p.LeaseID}
	}
	if p.Owner != identity.Address() {
		return response{Error: "storage owner mismatch"}
	}
	s.mu.Lock()
	authority := s.storageAuthority
	s.mu.Unlock()
	if !s.Ledger.Config().IsCommittee() {
		if err := s.verifyAuthority(ctx, authority); err != nil {
			return response{Error: "storage coordinator unavailable"}
		}
	}

	// A durable revocation authorizes releasing only this lease's reference
	// on this host. Each mutation also checks the host's custody records.
	checked := false
	check := func(ctx context.Context) error {
		if checked {
			return ctx.Err()
		}
		if s.Ledger.Config().IsCommittee() {
			if err := s.checkPurgeQuorum(ctx, p); err != nil {
				return err
			}
			checked = true
			return nil
		}
		r, err := s.call(ctx, authority, request{Method: "check-storage-purge", Purge: p})
		if err != nil {
			return err
		}
		if r.Accepted != p.LeaseID {
			return errors.New("missing purge authorization")
		}
		checked = true
		return nil
	}
	result := response{Accepted: p.LeaseID}
	for _, hash := range p.Hashes {
		err := s.Node.PurgeAuthorized(ctx, p.LeaseID, hash, check)
		if errors.Is(err, p2p.ErrUnattributedReplica) {
			result.Unattributed = append(result.Unattributed, hash)
		} else if err != nil {
			return response{Error: remoteError(err)}
		}
	}
	return result
}

// A connected non-voter can be asleep or unreachable. Reserve time for the
// actual signed revocation even if a peer never answers the discovery probe.
// committeeMembers checks each peer binding and de-duplicates voting seats.
func (s *Service) deletionMembers(ctx context.Context) []member {
	budget := 3 * time.Second
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline)/3)
	}
	probe, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	return s.committeeMembers(probe)
}

// Authorization is read-only. A slow voter cannot block the decision after a
// quorum independently confirms the same lease/host/hash request.
func (s *Service) checkPurgeQuorum(ctx context.Context, p *PurgeRequest) error {
	members := s.deletionMembers(ctx)
	required := s.Ledger.Config().Quorum()
	if len(members) < required {
		return errors.New("storage purge requires a connected validator quorum")
	}
	check, cancel := context.WithCancel(ctx)
	defer cancel()
	for reply := range s.committeeFanout(check, members, request{Method: "check-storage-purge", Purge: p}) {
		if reply.err == nil && reply.answer.Accepted == p.LeaseID {
			required--
			if required == 0 {
				return nil
			}
		}
	}
	return errors.New("storage purge lacks matching validator acknowledgements")
}

func (s *Service) RevokeStorage(ctx context.Context, authority string, lease rewards.Lease) ([]rewards.Assignment, error) {
	if s.Ledger.Config().IsCommittee() {
		var result []rewards.Assignment
		seen := map[string]bool{}
		acknowledgements := 0
		members := s.deletionMembers(ctx)
		if len(members) < s.Ledger.Config().Quorum() {
			return nil, errors.New("revocation requires a connected validator quorum")
		}
		// Notify every reachable validator concurrently. Merge all successful
		// custody histories, including old replicas lost during a repair.
		type receipt struct {
			locations []rewards.Assignment
			err       error
		}
		replies := make(chan receipt, len(members))
		for _, m := range members {
			go func(id string) {
				locations, err := s.revokeOn(ctx, id, lease)
				replies <- receipt{locations, err}
			}(m.id)
		}
		for range members {
			reply := <-replies
			if reply.err != nil {
				continue
			}
			acknowledgements++
			for _, a := range reply.locations {
				key := a.PeerID + "/" + a.Hash
				if !seen[key] {
					result = append(result, a)
					seen[key] = true
				}
			}
		}
		if acknowledgements < s.Ledger.Config().Quorum() {
			return nil, errors.New("revocation requires a validator quorum with custody records")
		}
		return result, nil
	}
	if err := s.verifyAuthority(ctx, authority); err != nil {
		return nil, err
	}
	return s.revokeOn(ctx, authority, lease)
}
func (s *Service) revokeOn(ctx context.Context, authority string, lease rewards.Lease) ([]rewards.Assignment, error) {
	identity, err := s.GetIdentity(ctx, s.Node.ID())
	if err != nil {
		return nil, err
	}
	var revoke *rewards.LeaseRevocation
	if s.Ledger.Config().IsCommittee() {
		revoke = rewards.SignLeaseRevocation(s.Ledger.Config(), lease.ID, s.wallet)
	}
	var locations []rewards.Assignment
	for {
		r, err := s.call(ctx, authority, request{Method: "revoke-storage", Revocation: revoke, Lease: &lease, RepairIdentity: &identity, StorageOffset: len(locations)})
		if err != nil {
			if err.Error() == unknownStorageLease {
				return nil, rewards.ErrUnknownStorageLease
			}
			return nil, err
		}
		if r.Accepted != lease.ID || len(r.RepairLocations) > custodyPageSize || (r.MoreLocations && len(r.RepairLocations) != custodyPageSize) {
			return nil, errors.New("invalid storage revocation acknowledgement")
		}
		locations = append(locations, r.RepairLocations...)
		if !r.MoreLocations {
			return locations, nil
		}
	}
}

func (s *Service) PurgeStorage(ctx context.Context, host, leaseID string, hashes []string) ([]string, error) {
	identity, err := s.GetIdentity(ctx, s.Node.ID())
	if err != nil {
		return nil, err
	}
	p := &PurgeRequest{LeaseID: leaseID, Owner: identity.Address(), Hashes: hashes}
	r, err := s.call(ctx, host, request{Method: "purge-storage", RepairIdentity: &identity, Purge: p})
	if err != nil {
		return nil, err
	}
	if r.Accepted != leaseID {
		return nil, errors.New("missing storage purge receipt")
	}
	expected := map[string]bool{}
	for _, hash := range hashes {
		expected[hash] = true
	}
	for _, hash := range r.Unattributed {
		if !expected[hash] {
			return nil, errors.New("unexpected storage purge receipt")
		}
		delete(expected, hash)
	}
	return r.Unattributed, nil
}
