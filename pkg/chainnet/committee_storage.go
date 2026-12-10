package chainnet

import (
	"context"
	"errors"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/rewards"
)

// Each result comes from a peer authenticated against the pinned committee.
// Send mutations to every reachable voter; one positive answer cannot admit
// unpaid data or authorize a purge.
func (s *Service) storageQuorum(ctx context.Context, req request, expected string) error {
	return s.storageQuorumWithMembers(ctx, req, expected, s.committeeMembers(ctx))
}

func (s *Service) storageQuorumWithMembers(ctx context.Context, req request, expected string, members []member) error {
	quorum := s.Ledger.Config().Quorum()
	if len(members) < quorum {
		return errors.New("storage requires a connected validator quorum")
	}
	type outcome struct {
		accepted bool
		err      error
	}
	// Authorization is a read-only check. A sleeping third voter need
	// not delay a shard after a verified majority approved it. Registration
	// and lease changes still reach every responding voter.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	replies := make(chan outcome, len(members))
	for _, m := range members {
		go func(id string) {
			r, e := s.call(ctx, id, req)
			replies <- outcome{e == nil && r.Accepted == expected, e}
		}(m.id)
	}
	accepted := 0
	priceRejected := 0
	var grace <-chan time.Time
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for range members {
		select {
		case <-grace:
			return nil
		case <-ctx.Done():
			if accepted >= quorum {
				return nil
			}
			return ctx.Err()
		case reply := <-replies:
			if reply.accepted {
				accepted++
				if accepted == quorum && (req.Method == "register" || req.Method == "reserve-upload") {
					timer = time.NewTimer(350 * time.Millisecond)
					grace = timer.C
				}
				if accepted >= quorum && (req.Method == "upload-ready" || req.Method == "authorize-upload" || req.Method == "authorize-upload-batch") {
					return nil
				}
			}
			if reply.err != nil && reply.err.Error() == ledger.StoragePriceChanged {
				priceRejected++
			}
		}
	}
	if accepted >= quorum {
		return nil
	}
	if priceRejected >= quorum {
		return errors.New(ledger.StoragePriceChanged)
	}
	return errors.New("storage request lacks matching validator acknowledgements")
}

func (s *Service) verifyCommitteeStorage(ctx context.Context, b ledger.Block, reports []capacityReport) error {
	if s.Engine == nil || len(b.Certificate) != 0 || len(b.Signature) != 0 || b.WelcomeAddress != "" {
		return errors.New("invalid storage proposal")
	}
	if len(b.Transactions) == 0 && len(b.VerifiedHosts) == 0 {
		if len(reports) != 0 || !(s.Ledger.PriceWindowTransitionDue(b.Slot) || s.Ledger.HourlyCloseDue(b.Slot)) {
			return errors.New("no governance transition at this slot")
		}
		return s.Ledger.ValidateProposal(b, time.Now())
	}
	expected, err := s.storageCandidate(ctx, b.Slot, b.PreviousHash, reports)
	if err != nil {
		return err
	}
	if expected.Hash() != b.Hash() {
		return errors.New("proposal differs from this validator's independently verified storage")
	}
	return nil
}

func (s *Service) SettleCommitteeStorage(ctx context.Context) error {
	slot, ok := rewards.LatestCompletedSlot(s.Ledger.Config(), s.committeeClock())
	if !ok {
		return nil
	}
	// Retry a round interrupted at a slot boundary only if this coordinator
	// actually attempted it while online. The ordinary current/previous-slot
	// validation window, fresh reports and certificate rules still apply.
	if slot > 0 && s.UploadReservationsEnabled() && s.coordinatorMu.lastAttempt.CompareAndSwap(slot, 0) && s.Ledger.RewardDue(slot-1) {
		return s.settleCommitteeSlot(ctx, slot-1)
	}
	return s.settleCommitteeSlot(ctx, slot)
}

func (s *Service) settleCommitteeSlot(ctx context.Context, slot uint64) error {
	if !s.authorityEngine() || !s.Ledger.Config().IsCommittee() {
		return nil
	}
	due := s.Ledger.PriceWindowTransitionDue(slot) || s.Ledger.HourlyCloseDue(slot)
	shared := s.UploadReservationsEnabled() && slot < s.Ledger.Config().TerminalSlots()
	if !s.Ledger.Config().PairNetwork() && s.Ledger.Config().HourlyPayouts() && !due && shared {
		fees, hosts := s.Engine.ReadyCapacity(slot)
		if len(fees) == 0 && len(hosts) == 0 {
			return nil
		}
	}
	if !due && !s.Engine.HasLabWork() && !shared {
		return nil
	}
	if !s.Ledger.RewardDue(slot) {
		return nil
	}
	members := s.committeeRoster(ctx, shared)
	if len(members) < s.Ledger.Config().Quorum() {
		return errors.New("waiting for storage validator quorum")
	}
	if members[0].id != s.Node.ID() {
		return nil
	}
	if err := s.coordinatorMu.acquire(ctx, true); err != nil {
		return err
	}
	defer s.coordinatorMu.Unlock()
	if !s.Ledger.RewardDue(slot) {
		return nil
	}
	if s.SharedCapacityEnabled() && s.hasUnsettledSolo(members, slot) {
		return s.settleSoloBatch(ctx, members, slot)
	}
	var reports []capacityReport
	parent := s.Ledger.Tip()
	due = s.Ledger.PriceWindowTransitionDue(slot) || s.Ledger.HourlyCloseDue(slot)
	if shared && !due {
		if latest, ok := rewards.LatestCompletedSlot(s.Ledger.Config(), s.committeeClock()); ok && latest == slot {
			s.coordinatorMu.lastAttempt.Store(slot + 1)
		}
		reports = s.collectCapacity(ctx, members, slot, parent)
		if len(reports) == 0 {
			if !s.Ledger.RewardDue(slot) {
				return nil
			}
			return errCapacityQuorum
		}
	}
	var b ledger.Block
	var err error
	if due {
		// Governance is driven by a confirmed calendar transition even if no host
		// is storing data. Proof settlement can follow in the same completed slot.
		b, err = s.Ledger.MakeBlock(slot, nil, nil)
	} else {
		b, err = s.storageCandidate(ctx, slot, parent, reports)
		if err == nil && len(b.Transactions) == 0 && len(b.VerifiedHosts) == 0 {
			// No evidence yet. Keep the slot open for a later proof or fee.
			return nil
		}
	}
	if err != nil {
		return err
	}
	final, err := s.proposeCommittee(ctx, committeeProposal{Block: b, Storage: true, Capacity: reports}, members)
	if err == nil && final.Hash() == b.Hash() {
		// A completed fee-only ballot must not consume the next round
		// retrying an already confirmed payment.
		s.coordinatorMu.lastAttempt.CompareAndSwap(slot+1, 0)
	}
	return err
}
