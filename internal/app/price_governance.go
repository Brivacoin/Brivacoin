package app

import (
	"context"
	"errors"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
)

func (s *Service) GetPriceGovernance() (ledger.PriceGovernance, error) {
	s.op.Lock()
	defer s.op.Unlock()
	if err := s.assertRunning(); err != nil {
		return ledger.PriceGovernance{}, err
	}
	return s.ledger.PriceGovernance(s.wallet.Address()), nil
}

func (s *Service) VoteStoragePrice(price string, windowStart uint64) (string, error) {
	s.op.Lock()
	defer s.op.Unlock()
	if err := s.assertRunning(); err != nil {
		return "", err
	}
	proposed, err := ledger.ParseAmount(price)
	if err != nil || proposed == 0 {
		return "", errors.New("enter a positive IBR price with up to eight decimals")
	}
	ctx, cancel := context.WithTimeout(s.ctx, 45*time.Second)
	defer cancel()
	authority := s.cfg.Network.AuthorityPeerID
	if _, err = s.rpc.Sync(ctx, authority); err != nil {
		return "", err
	}
	s.spend.Lock()
	defer s.spend.Unlock()
	pending, err := s.deliveryPaymentPending()
	if err != nil {
		return "", err
	}
	if s.walletQueueBusy() || pending || s.storagePaymentPending() {
		return "", errors.New("an earlier wallet payment is awaiting confirmation")
	}
	view := s.ledger.PriceGovernance(s.wallet.Address())
	if view.Status != "Open" || windowStart != view.WindowStartSlot || !view.Eligible || view.Voted {
		return "", errors.New("wallet is ineligible, already voted, or this window has closed")
	}
	tx, err := ledger.NewPriceVote(s.cfg.Network.Ledger, s.wallet, proposed, windowStart, s.ledger.Nonce(s.wallet.Address())+1)
	if err != nil {
		return "", err
	}
	if err = s.ledger.CheckVoteForSlot(tx, view.ConfirmedSlot); err != nil {
		return "", err
	}
	q := s.payments
	q.Prior = &tx
	q.VoteEnd = view.WindowEndSlot
	if err = s.saveWalletQueue(q); err != nil {
		return "", err
	}
	if _, err = s.rpc.Submit(ctx, authority, tx); err != nil {
		s.log("Signed vote saved for automatic retry: " + tx.ID())
	}
	return tx.ID(), nil
}
