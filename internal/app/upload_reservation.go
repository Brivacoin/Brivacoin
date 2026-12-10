package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
)

// The existing approval journal reserves the quoted amount locally. A small,
// separately signed grant lets the committee check the exact assignments while
// the owner's next transaction number remains available to payments and mail.
// No wallet or consensus lock is held across a network operation here.
func (s *Service) stageBeforeNonce(ctx context.Context, f *fileRecord) (bool, error) {
	if !f.QueuedUpload || f.PendingUpload != nil || f.PaymentNonce != 0 || f.PaymentID != "" || f.ReceiptPayment != nil || f.NeedsQuote || f.Deletion != nil ||
		f.Lease.Owner() != s.wallet.Address() || f.Lease.Verify(s.cfg.Network.Ledger) != nil || f.Lease.EndSlot <= s.currentSlot(time.Now()) {
		return false, errors.New("invalid upload reservation request")
	}
	price, err := s.ledger.StoragePriceForTerm(f.Lease.LogicalBytes, f.Lease.UntilDeleted)
	if err != nil {
		return false, err
	}
	if ledger.FormatAmount(price) != f.Price {
		if err := s.requireNewQuote(f); err != nil {
			return false, err
		}
		return false, errors.New(ledger.StoragePriceChanged)
	}
	if !f.ReservedUpload {
		// Persist this transition BEFORE requesting custody. A crash after the
		// first grant must never make Delete forget to revoke a remote lease.
		for _, p := range f.Placements {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			info, err := os.Lstat(filepath.Join(s.uploadStage(f.Lease.ID), p.Hash))
			if err != nil || !info.Mode().IsRegular() {
				return false, errors.New("missing encrypted staging for upload reservation")
			}
		}
		f.ReservedUpload = true
		f.Status = "Upload pending · requesting storage reservation"
		if err := s.storeRecord(*f); err != nil {
			return false, err
		}
	}
	// On reconnect, re-authorize the exact same content and resume only
	// missing fragments. Renew stale grants while waiting for a proof quorum.
	if f.UploadedShards < len(f.Placements) || f.GrantAt == 0 || time.Since(time.UnixMilli(f.GrantAt)) >= time.Minute {
		if err := s.rpc.ReserveUpload(ctx, f.Lease, price); err != nil {
			if err.Error() == ledger.StoragePriceChanged {
				if e := s.requireNewQuote(f); e != nil {
					return false, e
				}
			}
			return false, err
		}
		f.GrantAt = time.Now().UnixMilli()
		if f.UploadedShards < len(f.Placements) {
			if err := s.sendStagedShards(ctx, f); err != nil {
				return false, err
			}
		}
		if f.UploadedShards != len(f.Placements) || !validReceiptMasks(*f) {
			return false, errors.New("missing storage receipts")
		}
		if f.ReceiptsAt == 0 {
			f.ReceiptsAt = time.Now().UnixMilli()
		}
		f.Status = "Upload pending · saved on hosts, verifying storage"
		if err := s.storeRecord(*f); err != nil {
			return false, err
		}
	}
	// Recheck on the next queue pass if a validator still lacks evidence.
	// A disconnected holder must never occupy the next payment nonce.
	if err := s.rpc.CheckUploadProofs(ctx, f.Lease.ID); err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, nil
	}
	return true, nil
}

// Signed and unsigned user deliveries both get precedence over a new fee.
// Including unsigned drafts in deliveryPaymentPending itself would deadlock
// the transfer and message queues when both have work.
func (s *Service) deliveryDraftPending() (bool, error) {
	entries, err := os.ReadDir(s.outboxPath())
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if id, ok := strings.CutSuffix(entry.Name(), ".queue"); ok && safeParcelID(id) {
			return true, nil
		}
	}
	return false, nil
}
