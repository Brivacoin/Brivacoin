package chainnet

import (
	"context"
	"errors"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/rewards"
)

// AdvanceTestStart is a local-only entry point. There is deliberately no
// corresponding RPC. A new successful online probe is required for every
// attempt, including after a restart. A missed settlement is never backfilled.
func (s *Service) AdvanceTestStart(ctx context.Context, probe func(context.Context) bool, capacity func() int64) error {
	cfg := s.Ledger.Config()
	voter := s.committeeVoter()
	if voter == nil || cfg.TestStarter == "" || s.committeeSigner.Address() != cfg.TestStarter || !s.Ledger.StarterOpen() {
		return errors.New("this wallet is not starting the test network")
	}
	if probe == nil || ctx.Err() != nil || !probe(ctx) || ctx.Err() != nil {
		return errors.New("waiting for the wallet's Tor route to come online")
	}
	if !s.coordinatorMu.TryLock() {
		return nil
	}
	defer s.coordinatorMu.Unlock()
	if !s.Ledger.StarterOpen() || ctx.Err() != nil {
		return nil
	}
	if capacity == nil {
		return errors.New("local vault not ready")
	}
	bytes := capacity()
	if bytes < 5_000_000_000 || bytes > 16_000_000_000_000 || bytes%1_000_000_000 != 0 {
		return errors.New("local test vault size is outside the permitted range")
	}
	var b ledger.Block
	var err error
	now := s.committeeClock()
	if now.Unix() < cfg.GenesisTime {
		return errors.New("waiting for test genesis")
	}
	if s.Ledger.Height() == 0 {
		b, err = s.Ledger.MakeWelcomeBlock(0, s.wallet.Address())
	} else {
		slot, ok := rewards.LatestCompletedSlot(cfg, now)
		snap := s.Ledger.Snapshot()
		if !ok || slot >= cfg.TerminalSlots() || (snap.HasBlocks && slot <= snap.LastSlot) {
			return nil
		}
		if !s.Ledger.WelcomeClaimed(s.wallet.Address()) {
			return errors.New("reopen the initial test wallet for the first capacity round")
		}
		b, err = s.Ledger.MakeBlock(slot, nil, []ledger.HostWeight{{Address: s.wallet.Address(), Bytes: uint64(bytes)}})
	}
	if err != nil {
		return err
	}
	certified, err := voter.AttestStarter(b, now)
	if err != nil {
		return err
	}
	if err = s.applyCertificate(certified); err != nil {
		return err
	}
	// The next normal SyncAvailable round also catches up any late arrival.
	s.announceCertificate(ctx, certified)
	return nil
}
