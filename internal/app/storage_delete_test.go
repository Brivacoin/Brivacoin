package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/chainnet"
)

// Exercise owner authentication, a recipient that cannot answer the purge,
// the restartable encrypted deletion record and a later receipt, on real TCP.
func TestDeleteUploadedFileAfterHostReturns(t *testing.T) {
	t.Run("host-reconnects", func(t *testing.T) { checkDeletionRetry(t, false) })
	t.Run("host-purged-but-reply-lost", func(t *testing.T) { checkDeletionRetry(t, true) })
}

func checkDeletionRetry(t *testing.T, lostReply bool) {
	owner := runningServiceForChain(t, "ibr-lab-delete-file")
	holder := followerService(t, owner)
	discoverAppHosts(t, owner, []*Service{holder})
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if _, err := owner.ClaimWelcomeBonus(); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(t.TempDir(), "remove.txt")
	if err := os.WriteFile(src, []byte("delete one real encrypted file"), 0600); err != nil {
		t.Fatal(err)
	}
	q, err := owner.QuotePath(src)
	if err != nil {
		t.Fatal(err)
	}
	uploaded, err := owner.Upload(q.Token, 0)
	if err != nil {
		t.Fatal(err)
	}
	rec := owner.files[uploaded.ID]
	hash := rec.Lease.Assignments[0].Hash
	if _, err := holder.rpc.RevokeStorage(ctx, owner.node.ID(), rec.Lease); err == nil || !holder.vault.Has(hash) {
		t.Fatal("foreign wallet revoked or erased the owner's storage")
	}
	backup, err := os.ReadFile(filepath.Join(owner.dir, "catalog.enc"))
	if err != nil {
		t.Fatal(err)
	}
	holder.rpc.Close()
	msg, err := owner.DeleteFile(uploaded.ID)
	if err != nil || !strings.HasPrefix(msg, "Deletion pending") {
		t.Fatalf("offline deletion: %q %v", msg, err)
	}
	persisted, err := loadCatalog(filepath.Join(owner.dir, "catalog.enc"), owner.wallet)
	if err != nil {
		t.Fatal(err)
	}
	pending := persisted[uploaded.ID]
	if pending.Deletion == nil || !pending.Deletion.Revoked || len(pending.Manifest) != 0 || len(pending.Deletion.Remaining) != 1 || pending.Name == "remove.txt" {
		t.Fatal("offline deletion failed to remove the manifest or persist outstanding custody")
	}
	if err := owner.DownloadTo(uploaded.ID, filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("deleted file could still be downloaded")
	}
	holder.rpc, err = chainnet.New(holder.node, holder.wallet, holder.ledger, nil, filepath.Join(holder.dir, "ledger.json"))
	if err != nil {
		t.Fatal(err)
	}
	holder.rpc.EnableAutomaticUploads(owner.node.ID())
	if lostReply {
		if _, err := owner.rpc.PurgeStorage(ctx, holder.node.ID(), rec.Lease.ID, []string{hash}); err != nil || holder.vault.Has(hash) {
			t.Fatalf("could not simulate a lost receipt after deletion: %v", err)
		}
	}
	// Restart the cleanup worker with only the encrypted on-disk record.
	// A simultaneous transfer holding a read lock must not stall it.
	owner.files = persisted
	owner.op.RLock()
	worker, stop := context.WithTimeout(ctx, 8*time.Second)
	owner.wg.Add(1)
	go owner.resumeFileDeletions(worker)
	for worker.Err() == nil {
		owner.mu.Lock()
		_, pending := owner.files[uploaded.ID]
		owner.mu.Unlock()
		if !pending {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	owner.op.RUnlock()
	owner.wg.Wait()
	after, err := loadCatalog(filepath.Join(owner.dir, "catalog.enc"), owner.wallet)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := after[uploaded.ID]; exists {
		t.Fatal("background cleanup did not commit the final receipt on disk")
	}
	if holder.vault.Has(hash) {
		t.Fatal("returning host still serves the ciphertext")
	}
	if _, exists := owner.files[uploaded.ID]; exists {
		t.Fatal("acknowledged document remained in the catalog")
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("user's original source was touched: %v", err)
	}
	original := filepath.Join(t.TempDir(), "backup.enc")
	if err := os.WriteFile(original, backup, 0600); err != nil {
		t.Fatal(err)
	}
	if err := owner.ImportCatalog(original); err != nil {
		t.Fatal(err)
	}
	if _, exists := owner.files[uploaded.ID]; exists {
		t.Fatal("importing an older catalog restored the erased document")
	}
}
