package app

import (
	"brivacoin.local/ibr/pkg/ledger"
	"context"
	"errors"
	"time"
)

// The integration fixtures can request a grant explicitly. Vault activates automatically.
func (s *Service) ClaimWelcomeBonus() (string, error) {
	s.op.Lock()
	defer s.op.Unlock()
	if err := s.assertRunning(); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(s.ctx, 45*time.Second)
	defer cancel()
	if err := s.rpc.RequestWelcome(ctx, s.cfg.Network.AuthorityPeerID); err != nil {
		return "", err
	}
	if !s.ledger.WelcomeClaimed(s.wallet.Address()) {
		return "", errors.New("grant not confirmed yet")
	}
	return ledger.FormatAmount(s.cfg.Network.Ledger.WelcomeGrant()), nil
}
