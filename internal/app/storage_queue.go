package app

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
)

// All new signatures from the desktop wallet use the confirmed next nonce.
// Keep other approved uploads staged until the preceding payment is known.
func (s *Service) storagePaymentPending() bool {
	nonce := s.ledger.Nonce(s.wallet.Address())
	slot := s.currentSlot(time.Now())
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.files {
		if waitingOnStorage(f, nonce, slot) {
			return true
		}
	}
	return false
}
func (s *Service) deliveryPaymentPending() (bool, error) {
	nonce := s.ledger.Nonce(s.wallet.Address())
	entries, e := os.ReadDir(s.outboxPath())
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	for _, file := range entries {
		id, ok := strings.CutSuffix(file.Name(), ".enc")
		if !ok || !safeParcelID(id) {
			continue
		}
		p, e := s.outboxRead(id)
		if os.IsNotExist(e) {
			continue // Concurrent recall already removed or preserved the payment.
		}
		if e != nil {
			return false, e
		}
		if p.Tx.Nonce > nonce {
			return true, nil
		}
	}
	return false, nil
}

// Called while the document is locked. Only signing and persisting the
// payment require exclusive access to nonce allocation.
func (s *Service) fundStagedUpload(ctx context.Context, f *fileRecord, syncAt time.Time) (bool, error) {
	if !f.QueuedUpload || f.PendingUpload != nil || f.PaymentID != "" || f.PaymentNonce != 0 || f.NeedsQuote || f.Deletion != nil {
		return false, errors.New("upload has no eligible unsigned approval")
	}
	if f.ReservedUpload && (f.UploadedShards != len(f.Placements) || len(f.Placements) == 0 || !validReceiptMasks(*f)) {
		return false, errors.New("reserved upload still needs storage receipts")
	}
	if f.Lease.EndSlot <= s.currentSlot(time.Now()) {
		return false, errors.New("staged lease has expired")
	}
	if s.storagePaymentPending() {
		return false, nil
	}
	// A recovered catalog may contain an unsigned approval without the staged
	// ciphertext. Do not allocate a payment nonce for an unresumable upload.
	if err := f.Lease.Verify(s.cfg.Network.Ledger); err != nil {
		return false, err
	}
	stage := s.uploadStage(f.Lease.ID)
	for _, placement := range f.Placements {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		info, err := os.Lstat(filepath.Join(stage, placement.Hash))
		if err != nil || !info.Mode().IsRegular() {
			return false, errors.New("encrypted staging missing; restore the staged file or delete the queued upload")
		}
	}
	// Tor may take several seconds to reconnect. Do not hold the wallet lock
	// during network I/O. Recheck all conflicts under the lock before signing.
	// A short upload may have passed preflight just milliseconds ago.
	// Never reuse its result for deferred, restarted or slow approvals.
	if syncAt.IsZero() || time.Since(syncAt) > 2*time.Second {
		if _, e := s.rpc.Sync(ctx, s.cfg.Network.AuthorityPeerID); e != nil {
			return false, e
		}
	}
	s.spend.Lock()
	defer s.spend.Unlock()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	price, e := s.ledger.StoragePriceForTerm(uint64(f.Size), f.Lease.UntilDeleted)
	if e != nil {
		return false, e
	}
	if ledger.FormatAmount(price) != f.Price {
		if err := s.requireNewQuote(f); err != nil {
			return false, err
		}
		return false, errors.New("the storage quote has changed; choose the source file again")
	}
	if s.walletQueueBusy() || s.storagePaymentPending() {
		return false, nil
	}
	pending, e := s.deliveryPaymentPending()
	if e != nil || pending {
		return false, e
	}
	if draft, err := s.deliveryDraftPending(); err != nil || draft {
		return false, err
	}
	if s.ledger.HasConfirmedContract(f.Lease.ID) {
		return false, errors.New("storage contract already used; no new payment signed")
	}
	if s.ledger.Balance(s.wallet.Address()) < price {
		return false, errors.New("waiting for enough confirmed IBR")
	}
	tx, e := ledger.NewStoragePaymentForTerm(s.cfg.Network.Ledger, s.wallet, price, s.ledger.Nonce(s.wallet.Address())+1, f.Lease.ID, f.Lease.Weights(), f.Lease.LogicalBytes, f.Lease.UntilDeleted)
	if e != nil {
		return false, e
	}
	f.ReservedUpload = false
	f.GrantAt = 0
	f.QueuedUpload = false
	f.PendingUpload = &tx
	f.PaymentID = tx.ID()
	f.PaymentNonce = tx.Nonce
	f.Status = "Upload pending · encrypted staging saved"
	return true, s.storeRecord(*f)
}

// Confirmed dual-term prices can move while a payment is staged or while its
// shards await proof. The ledger rejects a stale payment. Release its approval
// without automatically signing a replacement or touching confirmed files.
func (s *Service) obsoleteStoragePrice(f fileRecord) bool {
	if !s.cfg.Network.Ledger.StorageChoice() || f.NeedsQuote || f.Deletion != nil || f.PaymentNonce == 0 {
		return false
	}
	price, err := s.ledger.StoragePriceForTerm(f.Lease.LogicalBytes, f.Lease.UntilDeleted)
	return err == nil && f.Price != ledger.FormatAmount(price) && f.PaymentNonce > s.ledger.Nonce(s.wallet.Address())
}

// Preserve QueuedUpload for an unsigned record so deleting it never attempts
// a remote revocation of a lease which was never submitted.
func (s *Service) requireNewQuote(f *fileRecord) error {
	f.NeedsQuote = true
	f.ReceiptPayment = nil
	f.PendingUpload = nil
	f.UploadedShards = 0
	f.ReceiptMasks = nil
	f.Status = "Storage price changed · select file for a new quote"
	if err := s.storeRecord(*f); err != nil {
		return err
	}
	return nil
}

// A retry never signs again after a payment has been journaled. QueuedUpload
// denotes the user's unsigned approval, PendingUpload the exact signed payment.
type uploadRetry struct {
	after   time.Time
	delay   time.Duration
	receipt bool
}

func (s *Service) advanceStorageQueue(ctx context.Context, cursor string) string {
	return s.advanceReadyUpload(ctx, cursor, nil)
}

func (s *Service) advanceReadyUpload(ctx context.Context, cursor string, retries map[string]uploadRetry) string {
	if ctx.Err() != nil || !s.op.TryRLock() {
		return cursor
	}
	defer s.op.RUnlock()
	now := time.Now()
	slot := s.currentSlot(now)
	paymentBusy := s.storagePaymentPending()
	nonce := s.ledger.Nonce(s.wallet.Address())
	s.mu.Lock()
	for id := range retries {
		if f, ok := s.files[id]; !ok || f.Deletion != nil || f.NeedsQuote || !f.QueuedUpload && f.PendingUpload == nil && f.ReceiptPayment == nil {
			delete(retries, id)
		}
	}
	first, next, receipt, confirmed := "", "", "", ""
	for id, f := range s.files {
		if s.fileRoutePaused(&f) && (f.QueuedUpload || f.PendingUpload != nil) && (f.PaymentNonce == 0 || f.PaymentNonce > nonce) {
			continue
		}
		retry := retries[id]
		if f.NeedsQuote || f.Deletion != nil || f.Lease.EndSlot <= slot || s.activeUploads[id] != nil || (now.Before(retry.after) && !(retry.receipt && f.PaymentNonce <= nonce)) {
			continue
		}
		// Completed, confirmed uploads need neither a price lookup nor network I/O.
		signed := f.PendingUpload != nil
		unsigned := f.QueuedUpload && !paymentBusy
		reprice := f.PaymentNonce > nonce && s.obsoleteStoragePrice(f)
		if !signed && !unsigned && !reprice {
			// Record a local confirmation before a slow next upload can
			// inflate its observed delay. No RPC is needed in this case.
			if f.ReceiptPayment != nil {
				if f.PaymentNonce <= nonce {
					if confirmed == "" || id < confirmed {
						confirmed = id
					}
				} else if now.Sub(time.UnixMilli(f.ReceiptsAt)) >= retryReceiptAfter && (receipt == "" || id < receipt) {
					receipt = id
				}
			}
			continue
		}
		if first == "" || id < first {
			first = id
		}
		if id > cursor && (next == "" || id < next) {
			next = id
		}
	}
	if next == "" {
		next = first
	}
	if next == "" {
		next = receipt
	}
	s.mu.Unlock()
	if confirmed != "" {
		s.advanceUploadRecord(ctx, confirmed, retries, true)
		cursor = confirmed
	}
	if next == "" {
		return cursor
	}
	return s.advanceUploadRecord(ctx, next, retries, false)
}

func (s *Service) advanceUploadRecord(ctx context.Context, next string, retries map[string]uploadRetry, confirmedOnly bool) string {
	// Manual retry, deletion and the original upload use this same lock.
	// Never wait on a busy file or replay a stale snapshot after deletion.
	lock := &s.fileWork[crc32.ChecksumIEEE([]byte(next))%uint32(len(s.fileWork))]
	if !lock.TryLock() {
		return next
	}
	defer lock.Unlock()
	s.mu.Lock()
	f, ok := s.files[next]
	s.mu.Unlock()
	if !ok || f.NeedsQuote || f.Deletion != nil || ctx.Err() != nil {
		return next
	}
	if confirmedOnly && (f.ReceiptPayment == nil || f.ReceiptPayment.Nonce > s.ledger.Nonce(s.wallet.Address())) {
		return next
	}
	if s.obsoleteStoragePrice(f) {
		if err := s.requireNewQuote(&f); err != nil {
			s.log("Could not update storage quote: " + err.Error())
		}
		return next
	}
	if f.PendingUpload == nil && !f.QueuedUpload {
		if f.ReceiptPayment != nil {
			err := s.followStorageReceipt(ctx, &f)
			if retries != nil && f.ReceiptPayment != nil {
				retries[next] = uploadRetry{after: time.Now().Add(retryReceiptAfter), receipt: true}
			}
			if err != nil && ctx.Err() == nil {
				s.log("Storage confirmation pending: " + err.Error())
			}
		}
		return next
	}
	transfer, cancel := context.WithTimeout(ctx, s.storageTransferTimeout(uploadWireBytes(f.Lease)))
	defer cancel()
	_, err := s.resumeQueuedUpload(transfer, &f)
	if err == nil && retries != nil && f.ReservedUpload && f.UploadedShards == len(f.Placements) {
		retries[next] = uploadRetry{after: time.Now().Add(2 * time.Second)}
	} else if err == nil || f.NeedsQuote {
		delete(retries, next)
	} else if retries != nil && ctx.Err() == nil {
		// A sleeping host should not monopolize the queue or fill the local log.
		previous := retries[next].delay
		delay := min(30*time.Second, max(2*time.Second, 2*previous))
		retries[next] = uploadRetry{after: time.Now().Add(delay), delay: delay}
		if previous == 0 {
			s.log("Upload interrupted. Automatic retry scheduled: " + err.Error())
		}
	}
	return next
}

func (s *Service) resumeQueuedUpload(ctx context.Context, f *fileRecord) (bool, error) {
	return s.resumeUploadAfterSync(ctx, f, time.Time{})
}

func (s *Service) resumeUploadAfterSync(ctx context.Context, f *fileRecord, syncAt time.Time) (bool, error) {
	ctx, stop := s.activeUpload(ctx, f.ID)
	defer stop()
	if f.PendingUpload != nil {
		return true, s.resumeAutomaticUpload(ctx, f)
	}
	if s.fileRoutePaused(f) {
		return false, errors.New(relayPaused)
	}
	if f.ReservedUpload || s.rpc.UploadReservationsEnabled() {
		ready, e := s.stageBeforeNonce(ctx, f)
		if e != nil || !ready {
			return false, e
		}
	}
	funded, err := s.fundStagedUpload(ctx, f, syncAt)
	if err != nil || !funded {
		return false, err
	}
	if staged, e := time.Parse(time.RFC3339Nano, f.Created); e == nil {
		delay := elapsedUpload(staged)
		s.log(fmt.Sprintf("Upload %.8s · wallet queue and approval %s.", f.ID, delay))
	}
	// fundStagedUpload just synchronized the ledger before signing.
	return true, s.sendApprovedUpload(ctx, f, true)
}

func (s *Service) resumeStorageQueue(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var cursor string
	retries := make(map[string]uploadRetry)
	connected := false
	for ctx.Err() == nil {
		// The queue starts as soon as the wallet is unlocked. Reconnection
		// cancels the backoff from a previous failed attempt.
		online := s.node.Peers() > 0
		if online && !connected {
			clear(retries)
		}
		connected = online
		if online || s.cfg.Network.Transport == "" {
			cursor = s.advanceReadyUpload(ctx, cursor, retries)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-s.storageWake:
		}
	}
}

func (s *Service) activeUpload(parent context.Context, id string) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	s.mu.Lock()
	if s.activeUploads == nil {
		s.activeUploads = make(map[string]context.CancelFunc)
	}
	s.activeUploads[id] = cancel
	s.mu.Unlock()
	return ctx, func() {
		cancel()
		s.mu.Lock()
		delete(s.activeUploads, id)
		s.mu.Unlock()
	}
}
