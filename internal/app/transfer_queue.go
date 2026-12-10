package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/chainnet"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

const maxPendingTransfers = 128

type transferIntent struct {
	ID     string
	To     string
	Amount ledger.Amount
	Signed *ledger.Transaction
}

type walletQueue struct {
	Genesis   string
	Owner     string
	Transfers []transferIntent
	Prior     *ledger.Transaction
	VoteEnd   uint64
}

type PendingTransfer struct {
	ID        string `json:"id"`
	Recipient string `json:"recipient"`
	Amount    string `json:"amount"`
	Status    string `json:"status"`
	TxID      string `json:"txid,omitempty"`
}

func loadWalletQueue(dir string, w *wallet.Wallet, cfg ledger.Config) (walletQueue, error) {
	q := walletQueue{Genesis: ledger.GenesisID(cfg), Owner: w.Address()}
	blob, err := localfs.Read(filepath.Join(dir, "wallet-payments.enc"), 256<<10)
	if os.IsNotExist(err) {
		return q, nil
	}
	if err != nil {
		return q, err
	}
	seed := w.Seed()
	defer clear(seed)
	raw, err := localfs.Open(seed, blob, "wallet-payments")
	if err != nil {
		return q, err
	}
	defer clear(raw)
	var saved walletQueue
	if err = json.Unmarshal(raw, &saved); err != nil {
		return q, err
	}
	if saved.Genesis != q.Genesis || saved.Owner != q.Owner || len(saved.Transfers) > maxPendingTransfers {
		return q, errors.New("saved payment queue belongs to a different wallet or network, or exceeds its limit")
	}
	seen := make(map[string]bool)
	for i, p := range saved.Transfers {
		if !safeParcelID(p.ID) || seen[p.ID] || !wallet.ValidateAddress(p.To) || p.Amount == 0 || p.Amount > ledger.MaxSupply {
			return q, errors.New("invalid saved transfer intent")
		}
		seen[p.ID] = true
		if tx := p.Signed; tx != nil && (i != 0 || tx.Kind != ledger.Transfer || tx.Sender() != q.Owner || tx.To != p.To || tx.Amount != p.Amount || tx.Verify(cfg) != nil) {
			return q, errors.New("signed transfer differs from saved approval")
		}
	}
	if tx := saved.Prior; tx != nil && (tx.Kind != ledger.PriceVote && tx.Kind != ledger.PrivateDelivery || tx.Sender() != q.Owner || tx.Verify(cfg) != nil || tx.Kind == ledger.PriceVote && saved.VoteEnd <= tx.VoteWindow) {
		return q, errors.New("invalid saved wallet transaction")
	}
	return saved, nil
}

// s.spend serializes queue changes. Persist a private copy before publishing
// it to signers or to the dashboard.
func (s *Service) saveWalletQueue(q walletQueue) error {
	raw, err := json.Marshal(q)
	if err != nil {
		return err
	}
	defer clear(raw)
	seed := s.wallet.Seed()
	defer clear(seed)
	blob, err := localfs.Seal(seed, raw, "wallet-payments")
	if err != nil {
		return err
	}
	if err = localfs.AtomicWrite(filepath.Join(s.dir, "wallet-payments.enc"), blob); err != nil {
		return err
	}
	s.mu.Lock()
	s.payments = q
	s.mu.Unlock()
	return nil
}

func (q walletQueue) summaries() []PendingTransfer {
	var list []PendingTransfer
	for _, p := range q.Transfers {
		item := PendingTransfer{ID: p.ID, Recipient: p.To, Amount: ledger.FormatAmount(p.Amount), Status: "Queued"}
		if p.Signed != nil {
			item.Status = "Awaiting confirmation"
			item.TxID = p.Signed.ID()
		}
		list = append(list, item)
	}
	return list
}

func (s *Service) walletQueueBusy() bool {
	q := s.payments
	for _, p := range q.Transfers {
		if p.Signed == nil || p.Signed.Nonce > s.ledger.Nonce(q.Owner) {
			return true
		}
	}
	return s.priorPending(q)
}

func (s *Service) priorPending(q walletQueue) bool {
	return q.Prior != nil && q.Prior.Nonce > s.ledger.Nonce(s.wallet.Address()) && (q.Prior.Kind != ledger.PriceVote || s.ledger.PriceGovernance(q.Owner).ConfirmedSlot < q.VoteEnd)
}

// Held by s.spend whenever a new approval is accepted. Signed records that
// are already reflected in the confirmed nonce must not be charged twice.
func (s *Service) availableToApprove() (ledger.Amount, error) {
	acct, _ := s.ledger.WalletTotals(s.wallet.Address())
	available := acct.Balance
	reserve := func(a ledger.Amount) { available -= min(available, a) }
	for _, p := range s.payments.Transfers {
		if p.Signed == nil || p.Signed.Nonce > acct.Nonce {
			reserve(p.Amount)
		}
	}
	slot := s.currentSlot(time.Now())
	s.mu.Lock()
	for _, f := range s.files {
		if f.NeedsQuote || f.Lease.EndSlot <= slot || f.Deletion != nil && (f.Deletion.Revoked || f.Deletion.Unavailable) {
			continue
		}
		if f.QueuedUpload || f.PaymentNonce > acct.Nonce || f.PendingUpload != nil && f.PendingUpload.Nonce > acct.Nonce {
			price, err := ledger.ParseAmount(f.Price)
			if err != nil {
				s.mu.Unlock()
				return 0, err
			}
			reserve(price)
		}
	}
	s.mu.Unlock()
	seen := map[string]bool{}
	if tx := s.payments.Prior; tx != nil && tx.Kind == ledger.PrivateDelivery {
		seen[tx.ContractID] = true
		if tx.Nonce > acct.Nonce {
			reserve(tx.Amount)
		}
	}
	entries, err := os.ReadDir(s.outboxPath())
	if os.IsNotExist(err) {
		return available, nil
	}
	if err != nil {
		return 0, err
	}
	// A draft may briefly coexist with the signed transaction across a crash.
	// Account for each envelope commitment once, even after it confirms.
	for _, entry := range entries {
		id, ext, _ := strings.Cut(entry.Name(), ".")
		if (ext != "enc" && ext != "recall") || !safeParcelID(id) {
			continue
		}
		p, err := s.outboxRead(id)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if seen[p.Tx.ContractID] {
			continue
		}
		seen[p.Tx.ContractID] = true
		if p.Tx.Nonce > acct.Nonce {
			reserve(p.Tx.Amount)
		}
	}
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".queue")
		if !ok || !safeParcelID(id) || seen[id] {
			continue
		}
		d, err := s.queuedDelivery(id)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return 0, err
		}
		fee, err := policy.ParcelFee(uint64(len(d.Raw)))
		if err != nil || d.Gift > ledger.MaxSupply-ledger.Amount(fee) {
			return 0, errors.New("invalid queued delivery fee")
		}
		reserve(ledger.Amount(fee) + d.Gift)
	}
	return available, nil
}

func (s *Service) reserveApproval(amount ledger.Amount) error {
	balance, err := s.availableToApprove()
	if err != nil {
		return err
	}
	if amount > balance {
		return fmt.Errorf("available after pending payments: %s IBR", ledger.FormatAmount(balance))
	}
	return nil
}

func (s *Service) approveTransfer(to string, amount ledger.Amount) (string, bool, error) {
	s.spend.Lock()
	defer s.spend.Unlock()
	if err := s.reserveApproval(amount); err != nil {
		return "", false, err
	}
	q := s.payments
	if len(q.Transfers) >= maxPendingTransfers {
		return "", false, errors.New("wallet transfer queue is full")
	}
	id, err := randomID(32)
	if err != nil {
		return "", false, err
	}
	q.Transfers = append(append([]transferIntent(nil), q.Transfers...), transferIntent{ID: id, To: to, Amount: amount})
	pending, err := s.deliveryPaymentPending()
	if err != nil {
		return "", false, err
	}
	wait := len(q.Transfers) > 1 || s.priorPending(q) || pending || s.storagePaymentPending()
	return id, wait, s.saveWalletQueue(q)
}

// Only the head is signed. When a persisted signature has become stale,
// never sign the same approval again: a restored wallet on another computer
// may have used that nonce. The user must review a conflict explicitly.
func (s *Service) nextWalletTransaction(requestID string) (*ledger.Transaction, error) {
	s.spend.Lock()
	defer s.spend.Unlock()
	q := s.payments
	owner := s.wallet.Address()
	if q.Prior != nil {
		if s.priorPending(q) {
			if requestID != "" {
				return nil, nil
			}
			return q.Prior, nil
		}
		q.Prior = nil
		q.VoteEnd = 0
		if err := s.saveWalletQueue(q); err != nil {
			return nil, err
		}
	}
	for len(q.Transfers) > 0 {
		head := q.Transfers[0]
		acct, _ := s.ledger.WalletTotals(owner)
		if head.Signed != nil {
			if head.Signed.Nonce > acct.Nonce {
				if requestID != "" && head.ID != requestID {
					return nil, nil
				}
				return head.Signed, nil
			}
			_, confirmed := s.ledger.ConfirmedTransaction(head.Signed.ID())
			q.Transfers = q.Transfers[1:]
			if err := s.saveWalletQueue(q); err != nil {
				return nil, err
			}
			if confirmed {
				s.log("Transfer confirmed: " + head.Signed.ID())
			} else {
				s.log("Transfer " + head.ID + " stopped: its nonce was confirmed for another transaction.")
			}
			continue
		}
		if requestID != "" && head.ID != requestID {
			return nil, nil
		}
		pending, err := s.deliveryPaymentPending()
		if err != nil {
			return nil, err
		}
		if pending || s.storagePaymentPending() || acct.Balance < head.Amount {
			return nil, nil
		}
		tx, err := ledger.NewTransfer(s.cfg.Network.Ledger, s.wallet, head.To, head.Amount, acct.Nonce+1)
		if err != nil {
			return nil, err
		}
		q.Transfers = append([]transferIntent(nil), q.Transfers...)
		q.Transfers[0].Signed = &tx
		if err := s.saveWalletQueue(q); err != nil {
			return nil, err
		}
		return &tx, nil
	}
	return nil, nil
}

func (s *Service) advanceWalletQueue(ctx context.Context, requestID string) (*ledger.Transaction, error) {
	defer s.bulk.priority.BeginPayment()()
	ctx = chainnet.WithWalletPriority(ctx)
	if _, err := s.rpc.Sync(ctx, s.cfg.Network.AuthorityPeerID); err != nil {
		return nil, err
	}
	tx, err := s.nextWalletTransaction(requestID)
	if err != nil || tx == nil {
		return tx, err
	}
	_, err = s.rpc.Submit(ctx, s.cfg.Network.AuthorityPeerID, *tx)
	return tx, err
}

func (s *Service) resumeWalletPayments(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !s.op.TryRLock() {
				continue
			}
			s.mu.Lock()
			active := len(s.payments.Transfers) > 0 || s.payments.Prior != nil
			s.mu.Unlock()
			if active {
				request, cancel := context.WithTimeout(ctx, 45*time.Second)
				_, _ = s.advanceWalletQueue(request, "")
				cancel()
			}
			s.op.RUnlock()
		}
	}
}

// Preserve the already authorized fee when the sender removes the envelope
// before its payment is final. The encrypted queue keeps no message bytes.
func (s *Service) preserveDeliveryPayment(tx ledger.Transaction) error {
	s.spend.Lock()
	defer s.spend.Unlock()
	if tx.Nonce <= s.ledger.Nonce(s.wallet.Address()) {
		return nil
	}
	q := s.payments
	if s.priorPending(q) && q.Prior.ID() != tx.ID() {
		return errors.New("another wallet signature is awaiting confirmation")
	}
	q.Prior = &tx
	q.VoteEnd = 0
	return s.saveWalletQueue(q)
}

func (s *Service) CancelQueuedTransfer(id string) error {
	s.op.RLock()
	defer s.op.RUnlock()
	if err := s.assertRunning(); err != nil {
		return err
	}
	s.spend.Lock()
	defer s.spend.Unlock()
	q := s.payments
	for i, p := range q.Transfers {
		if p.ID != id {
			continue
		}
		if p.Signed != nil {
			return errors.New("this transfer has already been signed")
		}
		remaining := make([]transferIntent, 0, len(q.Transfers)-1)
		remaining = append(remaining, q.Transfers[:i]...)
		q.Transfers = append(remaining, q.Transfers[i+1:]...)
		return s.saveWalletQueue(q)
	}
	return errors.New("queued transfer no longer present")
}
