package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/storage"
)

// Use two real local peers. The first upload has allocated its payment nonce
// before the link breaks. The next two approvals are still unsigned. None of
// these files may require a Resume click after reopening the wallet.
func TestUploadQueueRestartsAndDrainsAfterEachPayment(t *testing.T) {
	host := runningServiceForChainAt(t, "ibr-lab-upload-restart", time.Now().Add(-4*time.Minute))
	owner := followerService(t, host)
	discoverAppHosts(t, owner, []*Service{host})
	ctx := t.Context()
	if err := owner.rpc.RequestWelcome(ctx, host.node.ID()); err != nil {
		t.Fatal(err)
	}
	host.node.SetUploadAuthorizer(func(context.Context, string, string, string, uint32) error {
		return errors.New("simulated interruption before storage")
	})
	upload := func(name string) (FileSummary, error) {
		t.Helper()
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
		quote, err := owner.QuotePath(path)
		if err != nil {
			t.Fatal(err)
		}
		return owner.Upload(quote.Token, 0)
	}
	if _, err := upload("interrupted"); err == nil {
		t.Fatal("expected interruption")
	}
	var first fileRecord
	for _, f := range owner.files {
		first = f
	}
	if first.PendingUpload == nil || first.PaymentNonce != 1 {
		t.Fatal("signed payment was not staged")
	}
	for _, name := range []string{"second", "third"} {
		result, err := upload(name)
		if err != nil || !owner.files[result.ID].QueuedUpload {
			t.Fatalf("missing queued approval for %s: %v", name, err)
		}
	}
	w, cfg := owner.wallet, owner.cfg
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	v, err := storage.Open(filepath.Join(owner.dir, "vault.dat"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Load(filepath.Join(owner.dir, "ledger.json"), cfg.Network.Ledger)
	if err != nil {
		t.Fatal(err)
	}
	// Let the existing host finish its 500 ms peer-exchange cooldown.
	time.Sleep(550 * time.Millisecond)
	if err = owner.start(w, cfg, v, l); err != nil {
		v.Close()
		t.Fatal(err)
	}
	discoverAppHosts(t, owner, []*Service{host})
	ownerID := owner.node.ID()
	host.node.SetUploadAuthorizer(func(_ context.Context, peerID, leaseID, hash string, size uint32) error {
		if peerID != ownerID {
			return errors.New("unexpected owner")
		}
		return host.engine.AuthorizeUpload(w.Address(), host.node.ID(), leaseID, hash, size)
	})
	owner.wg.Add(1)
	go owner.resumeStorageQueue(owner.ctx)
	for expected := 1; expected <= 3; expected++ {
		deadline := time.Now().Add(20 * time.Second)
		for {
			owner.mu.Lock()
			var completed int
			for _, f := range owner.files {
				if !f.QueuedUpload && f.PendingUpload == nil && f.PaymentID != "" {
					completed++
				}
			}
			f := owner.files[first.ID]
			idle := len(owner.activeUploads) == 0
			owner.mu.Unlock()
			if f.PaymentID != first.PaymentID || f.PaymentNonce != first.PaymentNonce {
				t.Fatal("automatic resume replaced the original payment")
			}
			if completed == expected && idle {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("waiting for %d completions, have %d. Logs: %v", expected, completed, owner.State().Logs)
			}
			time.Sleep(25 * time.Millisecond)
		}
		if expected == 3 {
			break
		}
		// Simulate the normal ledger tick and background synchronization.
		owner.mu.Lock()
		var slot uint64
		for _, f := range owner.files {
			slot = max(slot, f.Lease.StartSlot)
		}
		owner.mu.Unlock()
		boundary := time.Unix(cfg.Network.Ledger.GenesisTime+int64(slot+uint64(expected))*cfg.Network.Ledger.SlotSeconds(), 0)
		if wait := time.Until(boundary); wait > 0 {
			time.Sleep(wait + 50*time.Millisecond)
		}
		if _, err = host.engine.Tick(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		if _, err = owner.rpc.Sync(ctx, host.node.ID()); err != nil {
			t.Fatal(err)
		}
	}
	if n := host.vault.Stats().Shards; n != 3 {
		t.Fatal("missing or duplicated ciphertext", n)
	}
	owner.mu.Lock()
	defer owner.mu.Unlock()
	seen := map[uint64]bool{}
	for _, f := range owner.files {
		if f.PaymentNonce == 0 || f.PaymentNonce > 3 || seen[f.PaymentNonce] || f.NeedsQuote || f.PendingUpload != nil || f.QueuedUpload {
			t.Fatal("invalid resumed upload", f.PaymentNonce, f.Status)
		}
		seen[f.PaymentNonce] = true
		if _, err := os.Stat(owner.uploadStage(f.Lease.ID)); !os.IsNotExist(err) {
			t.Fatal("staging was not released", err)
		}
	}
}
