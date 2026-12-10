package chainnet

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
)

// The coordinator cannot dictate who is online. Each signer independently
// probes the existing committee, then permits only its most recent view.
type recoveryView struct {
	mu      sync.Mutex
	parent  string
	members []string
	until   time.Time
}

func (s *Service) answerRecovery(r request, remote string) response {
	denied := response{Error: "recovery requires a matching local observation"}
	cfg := s.Ledger.Config()
	if !cfg.PairNetwork() || s.Engine == nil || r.Recovery == nil || len(r.Recovery.Proofs) > 0 || len(r.Recovery.Members) < 2 || len(r.Recovery.Members) >= cfg.Quorum() || r.Organizer == nil || !r.Organizer.Verify(remote, GenesisID(cfg)) || r.Organizer.Address() != r.Recovery.Members[0] {
		return denied
	}
	v := s.committeeVoter()
	if v == nil || s.Ledger.Tip() != r.ParentHash {
		return denied
	}
	if _, ok := cfg.CommitteeIndex(r.Organizer.PublicKey); !ok {
		return denied
	}
	s.recovery.mu.Lock()
	defer s.recovery.mu.Unlock()
	now := s.committeeClock()
	if s.recovery.parent != r.ParentHash || !now.Before(s.recovery.until) || !slices.Equal(s.recovery.members, r.Recovery.Members) {
		return denied
	}
	s.rotation.custody.Lock()
	defer s.rotation.custody.Unlock()
	if s.Engine.CustodyDigest() != r.Recovery.Custody {
		return denied
	}
	if r.Method == "committee-outage-ready" {
		return response{Accepted: r.ParentHash}
	}
	p, err := v.SignRecovery(r.ParentHash, *r.Recovery, now)
	if err != nil {
		return denied
	}
	return response{RecoveryProof: &p}
}

// RecoverValidators probes incumbents on a separate, slow timer. No proposed
// member can be an ordinary wallet, and every listed survivor has to sign.
// A missing signature never results in a smaller committee by omission.
func (s *Service) RecoverValidators(ctx context.Context) error {
	cfg := s.Ledger.Config()
	v := s.committeeVoter()
	if !cfg.PairNetwork() || cfg.Quorum() <= 2 || v == nil || s.Engine == nil || s.Ledger.Height() == 0 {
		return nil
	}
	parent := s.Ledger.Tip()
	// Only probe the full live set for recovery. The sampled page used
	// for regular votes can omit reachable seats on a crowded node.
	peers := s.Node.Host().Network().Peers()
	if len(peers) > 2*ledger.MaxPairCommittee {
		s.recovery.mu.Lock()
		s.recovery.parent = ""
		s.recovery.mu.Unlock()
		_, err := v.ObserveOutage(parent, false, s.committeeClock())
		return err
	}
	candidates := make([]member, len(peers))
	for i, id := range peers {
		candidates[i] = member{id: id.String()}
	}
	members := s.probeRoster(ctx, false, candidates)
	if ctx.Err() != nil || parent != s.Ledger.Tip() {
		return ctx.Err()
	}
	now := s.committeeClock()
	ready, err := v.ObserveOutage(parent, len(members) < cfg.Quorum(), now)
	s.recovery.mu.Lock()
	s.recovery.parent = ""
	if err != nil || !ready || len(members) < 2 || len(members) >= cfg.Quorum() {
		s.recovery.mu.Unlock()
		return err
	}
	roster := cfg.ActiveAddresses()
	var decision ledger.Recovery
	for _, m := range members {
		if int(m.index) >= len(roster) {
			s.recovery.mu.Unlock()
			return errors.New("roster changed during recovery")
		}
		decision.Members = append(decision.Members, roster[m.index])
	}
	s.recovery.parent = parent
	s.recovery.members = slices.Clone(decision.Members)
	s.recovery.until = now.Add(90 * time.Second)
	s.recovery.mu.Unlock()
	if members[0].id != s.Node.ID() {
		return nil
	}
	decision.Custody = s.Engine.CustodyDigest()
	if decision.Custody == "" {
		return errors.New("custody not synchronized")
	}
	org := s.bindIdentity(s.committeeSigner)
	req := request{Method: "committee-outage-ready", Organizer: &org, ParentHash: parent, Recovery: &decision}
	probe, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	for rep := range s.committeeFanout(probe, members, req) {
		if rep.err != nil || rep.answer.Accepted != parent {
			return errors.New("waiting for all recovery journals")
		}
	}
	if ctx.Err() != nil || s.Ledger.Tip() != parent {
		return ctx.Err()
	}
	req.Method = "committee-outage-sign"
	votes := make([]ledger.RecoveryProof, len(members))
	for rep := range s.committeeFanout(ctx, members, req) {
		if rep.err != nil || rep.answer.RecoveryProof == nil {
			return errors.New("missing survivor evidence")
		}
		i, ok := slices.BinarySearch(decision.Members, roster[rep.target.index])
		if !ok {
			return errors.New("unknown survivor")
		}
		votes[i] = *rep.answer.RecoveryProof
	}
	decision.Proofs = votes
	b, err := s.Ledger.MakeRecoveryBlock(parent, decision, s.committeeClock())
	if err != nil {
		return err
	}
	if err = s.applyCertificate(b); err != nil {
		return err
	}
	// Deliver directly to every signer, even if the reduced roster would
	// normally sample only a small subset of online peers.
	for range s.committeeFanout(ctx, members[1:], request{Method: "committee-commit", Certified: &b}) {
	}
	s.announceCertificate(ctx, b)
	return nil
}
