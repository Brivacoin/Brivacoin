package chainnet

import (
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/storage"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

type penaltyTracker struct {
	sync.Mutex
	awaiting []ledger.Penalty
}

// A failed sync, unknown build or invalid message does not establish intent.
// Verify a second signed vote against a *certified* vote for this ballot.
func (s *Service) observeConflict(b ledger.Block) {
	if !s.Ledger.Config().Rotating() || len(b.Certificate) > 4 || b.ChainID != s.Ledger.Config().ChainID {
		return
	}
	old, exists := s.Ledger.BlockAt(b.Height)
	if !exists || old.PreviousHash != b.PreviousHash {
		return
	}
	hash := b.Hash()
	for _, a := range b.Certificate {
		if len(a.Signature) != 64 {
			continue
		}
		for _, prior := range old.Certificate {
			if prior.Member == a.Member && prior.Ballot == a.Ballot && bytes.Equal(prior.PublicKey, a.PublicKey) {
				_ = s.receivePenalty(&ledger.Penalty{Height: b.Height, Member: a.Member, Key: hex.EncodeToString(a.PublicKey), Ballot: a.Ballot, Original: hex.EncodeToString(prior.Signature), Hash: hash, Signature: hex.EncodeToString(a.Signature)})
				break
			}
		}
	}
}

func (s *Service) receivePenalty(p *ledger.Penalty) response {
	if p == nil {
		return response{Error: "no proof of equivocation"}
	}
	if _, err := s.Ledger.MakePenaltyBlock(*p); err != nil {
		return response{Error: "invalid evidence"}
	}
	s.penalties.Lock()
	defer s.penalties.Unlock()
	for _, other := range s.penalties.awaiting {
		if other == *p {
			return response{Accepted: p.Hash}
		}
	}
	if len(s.penalties.awaiting) >= 32 {
		return response{Error: "evidence queue full"}
	}
	s.penalties.awaiting = append(s.penalties.awaiting, *p)
	return response{Accepted: p.Hash}
}

// Observers can relay a proof, but only an independent voting quorum can
// finalize a sanction. Evidence is rechecked at proposal and ledger replay.
func (s *Service) SettlePenalties(ctx context.Context) error {
	s.penalties.Lock()
	if len(s.penalties.awaiting) == 0 {
		s.penalties.Unlock()
		return nil
	}
	p := s.penalties.awaiting[0]
	s.penalties.Unlock()
	if _, err := s.Ledger.MakePenaltyBlock(p); err != nil {
		s.penalties.Lock()
		if len(s.penalties.awaiting) > 0 && s.penalties.awaiting[0] == p {
			s.penalties.awaiting = s.penalties.awaiting[1:]
		}
		s.penalties.Unlock()
		return nil
	}
	members := s.committeeMembers(ctx)
	if !s.ActiveValidator() {
		for range s.committeeFanout(ctx, members, request{Method: "committee-evidence", Penalty: &p}) {
		}
		return nil
	}
	if len(members) < s.Ledger.Config().Quorum() {
		return errors.New("waiting for evidence quorum")
	}
	if err := s.coordinatorMu.acquire(ctx, false); err != nil {
		return err
	}
	defer s.coordinatorMu.Unlock()
	b, err := s.Ledger.MakePenaltyBlock(p)
	if err != nil {
		return err
	}
	_, err = s.proposeCommittee(ctx, committeeProposal{Block: b}, members)
	return err
}

// Each compliant host releases its own attributable lease references only
// after verifying both the certified ban and an independent custody quorum.
// Re-running after reconnect is harmless. There is no remote filesystem API.
func (s *Service) PurgePenalizedUploads(ctx context.Context, v *storage.Vault) error {
	if v == nil || !s.Ledger.Config().Rotating() {
		return nil
	}
	var last error
	for lease, owner := range s.Ledger.SanctionedContracts() {
		for batch := 0; batch < 8; batch++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			hashes := v.LeasePieces(lease, MaxPurgeBatch)
			if len(hashes) == 0 {
				break
			}
			req := PurgeRequest{LeaseID: lease, Owner: owner, Hashes: hashes}
			attempt, cancel := context.WithTimeout(ctx, 5*time.Second)
			err := s.checkPurgeQuorum(attempt, &req)
			cancel()
			if err != nil {
				last = err
				break
			}
			check := func(ctx context.Context) error {
				if !s.Ledger.Banned(owner) || !s.Ledger.StoragePaidBy(lease, owner) {
					return errors.New("missing certified suspension")
				}
				return ctx.Err()
			}
			for _, hash := range hashes {
				if err = s.Node.PurgeAuthorized(ctx, lease, hash, check); err != nil {
					return err
				}
			}
		}
	}
	return last
}
