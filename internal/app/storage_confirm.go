package app

import (
	"context"
	"errors"
	"fmt"
	"math/bits"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
)

func uploadReceiptStatus(f fileRecord) string {
	var received, total int
	for i, p := range f.Placements {
		total += len(p.Replicas)
		if i < len(f.ReceiptMasks) {
			received += bits.OnesCount8(f.ReceiptMasks[i])
		} else if len(f.ReceiptMasks) == 0 && i < f.UploadedShards {
			received += len(p.Replicas)
		}
	}
	if f.ReservedUpload && total > 0 && received == total {
		return "Upload pending · saved on hosts, waiting for proofs or prior payments"
	}
	return fmt.Sprintf("Upload pending · %d of %d fragment copies acknowledged", received, total)
}

const retryReceiptAfter = time.Minute

func waitingOnStorage(f fileRecord, nonce, slot uint64) bool {
	if f.Lease.EndSlot <= slot || f.NeedsQuote || f.Deletion != nil && (f.Deletion.Revoked || f.Deletion.Unavailable) {
		return false
	}
	return f.PaymentNonce > nonce || f.PendingUpload != nil && f.PendingUpload.Nonce > nonce
}

// A lost registration can leave a signed payment without a sender after
// the last receipt. Preserve that exact payment independently of staging.
// This path never allocates a nonce, signs a replacement, or uploads data.
func (s *Service) followStorageReceipt(ctx context.Context, f *fileRecord) error {
	tx := f.ReceiptPayment
	if tx == nil || f.Deletion != nil || f.NeedsQuote || f.PendingUpload != nil || f.QueuedUpload {
		return errors.New("invalid storage receipt state")
	}
	if tx.ID() != f.PaymentID || tx.Nonce != f.PaymentNonce || tx.Sender() != s.wallet.Address() ||
		tx.Kind != ledger.StoragePayment || tx.ContractID != f.Lease.ID || f.Lease.Owner() != tx.Sender() ||
		!tx.MatchesStorageTerms(s.cfg.Network.Ledger, f.Lease.LogicalBytes, f.Lease.UntilDeleted) || tx.Verify(s.cfg.Network.Ledger) != nil {
		return errors.New("storage receipt differs from approved payment")
	}
	if tx.Nonce <= s.ledger.Nonce(s.wallet.Address()) {
		_, confirmed := s.ledger.ConfirmedTransaction(f.PaymentID)
		f.ReceiptPayment = nil
		// A restored catalog may be ahead of the local ledger. State derives
		// the confirmed status only from the currently accepted chain.
		if !confirmed {
			f.Status = "Payment conflict · review the wallet before uploading again"
			f.NeedsQuote = true
		}
		if err := s.storeRecord(*f); err != nil {
			return err
		}
		if confirmed {
			delay := elapsedUpload(time.UnixMilli(f.ReceiptsAt))
			s.log(fmt.Sprintf("Upload %.8s · block confirmation observed %s after receipts.", f.ID, delay))
		} else {
			s.log(fmt.Sprintf("Upload %.8s · another transaction used the approved nonce. No new payment was signed.", f.ID))
		}
		s.notifyStorageQueue()
		return nil
	}
	if tx.Nonce != s.ledger.Nonce(s.wallet.Address())+1 || f.Lease.Revision != 0 || f.Lease.Verify(s.cfg.Network.Ledger) != nil {
		return errors.New("waiting for the original storage payment history")
	}
	attempt, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	_, err := s.rpc.Register(attempt, s.cfg.Network.AuthorityPeerID, f.Lease, *tx)
	if err == nil {
		s.log(fmt.Sprintf("Upload %.8s · original storage payment resubmitted while awaiting a block.", f.ID))
	}
	return err
}

func elapsedUpload(start time.Time) time.Duration {
	return max(time.Duration(0), time.Since(start).Round(time.Millisecond))
}

// Called by the background ledger worker. Coalesce multiple confirmations
// without ever blocking a validator waiting for an upload to finish.
func (s *Service) notifyStorageQueue() {
	select {
	case s.storageWake <- struct{}{}:
	default:
	}
}
