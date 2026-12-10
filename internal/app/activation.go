package app

import (
	"context"
	"time"
)

// Each public wallet makes one authenticated request as soon as it can reach
// other peers. An interrupted acknowledgement can be retried safely. The
// signer serializes grants and the ledger records the recipient permanently.
func (s *Service) activateWallet(ctx context.Context) {
	defer s.wg.Done()
	cfg := s.cfg.Network.Ledger
	address := s.wallet.Address()
	delay := 2 * time.Second
	for ctx.Err() == nil {
		account, totals := s.ledger.WalletTotals(address)
		if account.Welcomed || cfg.WelcomeRemaining(totals.WelcomeIssued) < cfg.WelcomeGrant() {
			return
		}
		attempt, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := s.rpc.RequestWelcome(attempt, s.cfg.Network.AuthorityPeerID)
		cancel()
		if err == nil {
			return
		}
		if delay == 2*time.Second && ctx.Err() == nil {
			s.log("Wallet activation is pending. This node will retry automatically.")
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay = min(30*time.Second, 2*delay)
	}
}
