package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStorageQueueAndIndependentDeletion(t *testing.T) {
	owner := runningServiceForChainAt(t, "ibr-lab-file-queue", time.Now().Add(-4*time.Minute))
	host := followerService(t, owner)
	discoverAppHosts(t, owner, []*Service{host})
	ctx := context.Background()
	if err := owner.rpc.RequestWelcome(ctx, owner.node.ID()); err != nil {
		t.Fatal(err)
	}
	upload := func(name string) FileSummary {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
		q, err := owner.QuotePath(path)
		if err != nil {
			t.Fatal(err)
		}
		result, err := owner.Upload(q.Token, 0)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	first := upload("first")
	second := upload("second")
	third := upload("cancel")
	if owner.files[first.ID].QueuedUpload || !owner.files[second.ID].QueuedUpload || !owner.files[third.ID].QueuedUpload {
		t.Fatal("files did not use independent approval queue")
	}
	// Simulate another in-flight upload. Deleting an unrelated queued document
	// requires neither a new nonce nor the exclusive wallet operation lock.
	owner.op.RLock()
	deleted := make(chan error, 1)
	go func() { _, err := owner.DeleteFile(third.ID); deleted <- err }()
	select {
	case err := <-deleted:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(time.Second):
		t.Error("unrelated upload blocked deletion")
	}
	owner.op.RUnlock()
	if _, ok := owner.files[third.ID]; ok {
		t.Fatal("cancelled staging retained")
	}
	target := time.Unix(owner.cfg.Network.Ledger.GenesisTime+int64(owner.files[first.ID].Lease.StartSlot+1)*owner.cfg.Network.Ledger.SlotSeconds(), 0)
	if wait := time.Until(target); wait > 0 {
		time.Sleep(wait + 50*time.Millisecond)
	}
	if _, err := owner.engine.Tick(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	owner.advanceStorageQueue(ctx, "")
	if owner.files[first.ID].ReceiptPayment != nil {
		t.Fatal("confirmation delayed until after the next queue pass")
	}
	stored := owner.files[second.ID]
	if stored.QueuedUpload || stored.PendingUpload != nil || stored.PaymentNonce != 2 || stored.PaymentID == owner.files[first.ID].PaymentID {
		t.Fatal("second upload failed to resume with distinct nonce", stored.Status)
	}
}
