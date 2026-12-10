package chainnet

import (
	"context"
	"errors"

	"brivacoin.local/ibr/pkg/launchproof"
)

// SettleGap proposes only completed, externally timestamped intervals not
// used for ordinary settlement. Each active signer verifies the same history.
// A timeout or local journal alone never modifies balances or the roster.
func (s *Service) SettleGap(ctx context.Context, page launchproof.Page) error {
	cfg := s.Ledger.Config()
	if !cfg.PairNetwork() || cfg.FounderOnly() || cfg.LaunchOperator() == "" || !s.ActiveValidator() || page.Empty() || !page.ShapeOK() {
		return errors.New("invalid gap evidence or inactive proposer")
	}
	members := s.committeeMembers(ctx)
	if len(members) < cfg.Quorum() {
		return errors.New("waiting for recovery reward quorum")
	}
	if err := s.coordinatorMu.acquire(ctx, true); err != nil {
		return err
	}
	defer s.coordinatorMu.Unlock()
	if !s.ActiveValidator() {
		return errors.New("validator roster changed")
	}
	b, err := s.Ledger.MakeLaunchBlock(page, s.committeeClock())
	if err != nil {
		return err
	}
	_, err = s.proposeCommittee(ctx, committeeProposal{Block: b}, members)
	return err
}
