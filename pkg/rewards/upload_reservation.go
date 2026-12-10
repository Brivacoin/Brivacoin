package rewards

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/wallet"
)

// UploadReservation is a short-lived permission for an exact, funded upload
// on the preview committee. This signature cannot be submitted as a payment.
// The lease ID commits to the genesis, owner, placements and billing term.
type UploadReservation struct {
	Amount    ledger.Amount `json:"amount"`
	Expires   int64         `json:"expires"`
	Signature []byte        `json:"signature"`
}

const reservationLifetime = 30 * time.Minute

func (r UploadReservation) payload(id string) []byte {
	r.Signature = nil
	b, _ := json.Marshal(r)
	return append([]byte("IBR/staging/1\x00"+id+"\x00"), b...)
}

func SignUploadReservation(w *wallet.Wallet, id string, amount ledger.Amount, now time.Time) UploadReservation {
	r := UploadReservation{Amount: amount, Expires: now.Add(reservationLifetime).Unix()}
	r.Signature = w.Sign(r.payload(id))
	return r
}

func (r UploadReservation) authentic(l Lease) bool {
	return r.Amount > 0 && r.Amount <= ledger.MaxSupply && len(l.OwnerPublicKey) == ed25519.PublicKeySize &&
		ed25519.Verify(l.OwnerPublicKey, r.payload(l.ID), r.Signature)
}

// Called under e.mu. A reservation cannot create rewards or an entry in the
// ledger. When the quote or balance changes, further writes fail closed.
func (e *Engine) activeReservation(x leaseEntry) bool {
	r := x.Reservation
	if r == nil || r.Expires <= e.cfg.Now().Unix() || x.Lease.EndSlot <= e.currentSlot() || e.cfg.Ledger.HasConfirmedContract(x.Lease.ID) {
		return false
	}
	q, err := e.cfg.Ledger.StoragePriceForTerm(x.Lease.LogicalBytes, x.Lease.UntilDeleted)
	return err == nil && q == r.Amount
}

// Count the same lease only once through the transition from reservation to
// a final signed fee. The budget is conservative even on a stale local tip.
func (e *Engine) canFund(owner, except string, amount ledger.Amount) bool {
	balance := e.cfg.Ledger.Balance(owner)
	for _, x := range e.state.Leases {
		if x.Reservation == nil || x.Lease.ID == except || x.Lease.Owner() != owner || !e.activeReservation(x) {
			continue
		}
		if balance < x.Reservation.Amount {
			return false
		}
		balance -= x.Reservation.Amount
	}
	for _, tx := range e.state.Pending {
		if tx.Kind == ledger.StoragePayment && tx.ContractID != except && tx.Sender() == owner && tx.Nonce > e.cfg.Ledger.Nonce(owner) {
			if balance < tx.Amount {
				return false
			}
			balance -= tx.Amount
		}
	}
	return balance >= amount
}

// A competing user transfer may use the next nonce but cannot spend the
// reserved fee. This is a preview voting policy, not a change to replay rules.
func (e *Engine) AllowsUserPayment(tx ledger.Transaction) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.canFund(tx.Sender(), "", tx.Amount)
}

func (e *Engine) ReserveUpload(l Lease, r UploadReservation) error {
	cfg := e.cfg.Ledger.Config()
	if !e.activeSigner() || e.excluded(l) || !cfg.IsLab() || !cfg.IsCommittee() || !cfg.StorageChoice() || (cfg.TestStarter == "" && !cfg.HourlyPayouts()) || l.Revision != 0 || l.AutoRepair || l.Verify(cfg) != nil || !r.authentic(l) {
		return errors.New("invalid signed upload reservation")
	}
	owner := l.Owner()
	for _, a := range l.Assignments {
		if a.Address == owner {
			return errors.New("self-hosted data cannot earn lab rewards")
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fatal != nil {
		return e.fatal
	}
	e.pruneSettled()
	now := e.cfg.Now()
	slot := e.currentSlot()
	if e.cfg.Ledger.StarterOpen() || r.Expires <= now.Unix() || r.Expires > now.Add(reservationLifetime+30*time.Second).Unix() || l.StartSlot > slot+1 || l.EndSlot <= slot || e.cfg.Ledger.HasConfirmedContract(l.ID) {
		return errors.New("upload reservation unavailable or expired")
	}
	if _, retired := e.state.Retired[l.ID]; retired {
		return errors.New("storage lease is retired")
	}
	q, err := e.cfg.Ledger.StoragePriceForTerm(l.LogicalBytes, l.UntilDeleted)
	if err != nil || q != r.Amount {
		return errors.New(ledger.StoragePriceChanged)
	}
	if !e.canFund(owner, l.ID, r.Amount) {
		return errors.New("insufficient available IBR for upload reservation")
	}
	for _, tx := range e.state.Pending {
		if tx.ContractID == l.ID {
			return errors.New("storage fee already signed")
		}
	}
	index, total := -1, len(l.Assignments)
	for i, x := range e.state.Leases {
		if x.Lease.ID != l.ID {
			total += len(x.assignments())
			continue
		}
		if x.TrustedBootstrap || x.Reservation == nil || !sameSignedLease(x.Lease, l) {
			return errors.New("conflicting registered lease")
		}
		if x.Reservation.Expires >= r.Expires && x.Reservation.Amount == r.Amount {
			return nil
		}
		index = i
	}
	if total > MaxAssignments || (index < 0 && len(e.state.Leases) >= MaxLeases) {
		return errors.New("storage reservation capacity reached")
	}
	r.Signature = slices.Clone(r.Signature)
	old := e.state.Leases
	e.state.Leases = slices.Clone(old)
	if index < 0 {
		e.state.Leases = append(e.state.Leases, leaseEntry{Lease: cloneLease(l), Reservation: &r})
	} else {
		e.state.Leases[index].Reservation = &r
	}
	if err := e.save(); err != nil {
		e.state.Leases = old
		return err
	}
	return nil
}

// Check proof readiness before asking the payer to allocate a nonce. Ordinary
// final settlement repeats the evidence checks on each voting validator.
func (e *Engine) UploadReady(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fatal != nil {
		return false
	}
	now := e.cfg.Now()
	liveAge := 2 * time.Duration(e.cfg.Ledger.Config().SlotSeconds()) * time.Second
	for _, x := range e.state.Leases {
		if !e.activeSigner() || x.Lease.ID != id || e.excluded(x.Lease) || !e.activeReservation(x) {
			continue
		}
		if !e.canFund(x.Lease.Owner(), id, x.Reservation.Amount) {
			return false
		}
		live := map[string]bool{}
		for _, a := range x.assignments() {
			at, ok := e.capacity.verified[keyFor(x.Lease, a)]
			age := now.Sub(at)
			if !ok || age < 0 || age >= maxProofAge {
				return false
			}
			live[a.PeerID] = live[a.PeerID] || age < liveAge
		}
		for _, ok := range live {
			if !ok {
				return false
			}
		}
		return len(live) > 0
	}
	return false
}
