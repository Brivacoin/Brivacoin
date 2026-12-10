package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/repair"
)

func TestStorageReceiptRetryPreservesOriginalAndReleasesQueue(t *testing.T) {
	owner := runningServiceForChainAt(t, "ibr-lab-storage-receipt", time.Now().Add(-4*time.Minute))
	host := followerService(t, owner)
	discoverAppHosts(t, owner, []*Service{host})
	ctx := t.Context()
	if err := owner.rpc.RequestWelcome(ctx, owner.node.ID()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "receipt.txt")
	if err := os.WriteFile(path, []byte("keep the original payment"), 0600); err != nil {
		t.Fatal(err)
	}
	q, err := owner.QuotePath(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := owner.Upload(q.Token, 0)
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := loadCatalog(filepath.Join(owner.dir, "catalog.enc"), owner.wallet)
	if err != nil {
		t.Fatal(err)
	}
	f := reopened[r.ID]
	if f.ReceiptPayment == nil || f.ReceiptPayment.ID() != f.PaymentID || f.ReceiptsAt == 0 || f.PendingUpload != nil || !owner.storagePaymentPending() {
		t.Fatal("catalog did not preserve the signed payment after all receipts")
	}
	if _, err := os.Stat(owner.uploadStage(f.Lease.ID)); !os.IsNotExist(err) {
		t.Fatal("unneeded staging files after receipts", err)
	}
	invalid := f
	invalid.PaymentNonce++
	if err := owner.followStorageReceipt(ctx, &invalid); err == nil {
		t.Fatal("attempted to submit a mismatched payment")
	}
	retries := make(map[string]uploadRetry)
	if owner.advanceReadyUpload(ctx, "", retries) != "" {
		t.Fatal("resubmitted too early")
	}
	f.ReceiptsAt = time.Now().Add(-2 * retryReceiptAfter).UnixMilli()
	if err := owner.storeRecord(f); err != nil {
		t.Fatal(err)
	}
	if owner.advanceReadyUpload(ctx, "", retries) != r.ID || !retries[r.ID].receipt {
		t.Fatal("missed a stalled registration")
	}
	if owner.advanceReadyUpload(ctx, "", retries) != "" {
		t.Fatal("did not throttle repeated registrations")
	}
	if _, err := owner.RetryStorage(f.ID); err != nil {
		t.Fatal(err)
	}
	if owner.engine.Pending() != 1 || host.vault.Stats().Shards != 1 || owner.files[f.ID].PaymentID != f.PaymentID {
		t.Fatal("retry charged twice, changed the approval, or resent the file")
	}
	end := time.Unix(owner.cfg.Network.Ledger.GenesisTime+int64(f.Lease.StartSlot+1)*owner.cfg.Network.Ledger.SlotSeconds(), 0)
	if wait := time.Until(end); wait > 0 {
		time.Sleep(wait + 50*time.Millisecond)
	}
	if _, err := owner.engine.Tick(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if owner.advanceReadyUpload(ctx, "", retries) != r.ID || owner.files[r.ID].ReceiptPayment != nil || owner.storagePaymentPending() {
		t.Fatal("missed confirmation during registration backoff")
	}
	if !strings.Contains(owner.State().Files[0].Status, "payment confirmed") || strings.Contains(owner.files[r.ID].Status, "payment confirmed") {
		t.Fatal("payment status must come from the ledger")
	}
}

func TestStorageWakeCoalescesAndReceiptProgressCountsCopies(t *testing.T) {
	s := &Service{storageWake: make(chan struct{}, 1)}
	s.notifyStorageQueue()
	s.notifyStorageQueue()
	if len(s.storageWake) != 1 {
		t.Fatal("queue wake missing or duplicated")
	}
	f := fileRecord{Placements: []repair.Placement{{Replicas: make([]p2p.Replica, 2)}, {Replicas: make([]p2p.Replica, 2)}}, ReceiptMasks: []byte{3, 2}}
	if !strings.Contains(uploadReceiptStatus(f), "3 of 4") {
		t.Fatal(uploadReceiptStatus(f))
	}
}

func TestCollectShardResultsDrainsReadyCopiesWithoutWaitingForRemainingHosts(t *testing.T) {
	replies := make(chan shardResult, maxBulk)
	replies <- shardResult{job: shardJob{index: 1}}
	replies <- shardResult{job: shardJob{index: 0}, err: os.ErrPermission}
	replies <- shardResult{job: shardJob{index: 2}}
	var batch [maxBulk]shardResult
	results := collectShardResults(replies, &batch)
	if len(results) != 3 || results[0].job.index != 1 || results[1].err != os.ErrPermission || results[2].job.index != 2 {
		t.Fatal("mixed failure and successful receipts must be processed together", results)
	}
}
