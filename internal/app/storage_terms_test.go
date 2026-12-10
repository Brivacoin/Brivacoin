package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
)

func TestDualStorageRequoteAndRealUpload(t *testing.T) {
	owner := runningServiceForEconomy(t, "ibr-lab-dual-upload-unit", time.Now(), ledger.DualEconomyVersion)
	host := followerService(t, owner)
	discoverAppHosts(t, owner, []*Service{host})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Second)
	defer cancel()
	if err := owner.rpc.RequestWelcome(ctx, owner.node.ID()); err != nil {
		t.Fatal(err)
	}
	if !owner.State().StorageChoice || owner.State().OneTimeStorage {
		t.Fatal("choice unavailable in desktop")
	}
	data := bytes.Repeat([]byte("a"), 10000)
	path := filepath.Join(t.TempDir(), "owner.txt")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	monthly, err := owner.QuotePath(path)
	if err != nil || monthly.Price != "0.00000005" || monthly.UntilDeleted {
		t.Fatalf("monthly quote %+v: %v", monthly, err)
	}
	permanent, err := owner.RequoteStorage(monthly.Token, true)
	if err != nil || permanent.Price != "0.00000050" || !permanent.UntilDeleted || permanent.Token == monthly.Token {
		t.Fatalf("one-time quote %+v: %v", permanent, err)
	}
	if _, err := owner.Upload(monthly.Token, 0); err == nil {
		t.Fatal("superseded token accepted")
	}
	uploaded, err := owner.Upload(permanent.Token, 0)
	if err != nil || !uploaded.UntilDeleted {
		t.Fatalf("one-time upload: %+v %v", uploaded, err)
	}
	owner.mu.Lock()
	rec := owner.files[uploaded.ID]
	owner.mu.Unlock()
	if !rec.Lease.UntilDeleted || rec.Lease.EndSlot != ^uint64(0) || rec.PendingUpload != nil || rec.QueuedUpload {
		t.Fatal("invalid staged one-time lease")
	}
	if host.vault.Stats().Used == 0 {
		t.Fatal("encrypted shards missing")
	}
	end := time.Unix(owner.cfg.Network.Ledger.GenesisTime+int64(rec.Lease.StartSlot+1)*owner.cfg.Network.Ledger.SlotSeconds(), 0)
	if delay := time.Until(end); delay > 0 {
		time.Sleep(delay + 100*time.Millisecond)
	}
	if _, err := owner.engine.Tick(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	tx, ok := owner.ledger.ConfirmedTransaction(rec.PaymentID)
	if !ok || tx.Amount != 50 || !tx.PermanentStorage() || tx.StorageBytes != 10000 {
		t.Fatalf("invalid settled payment %+v", tx)
	}
	dst := filepath.Join(t.TempDir(), "received.txt")
	if err := owner.DownloadTo(uploaded.ID, dst); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(dst); err != nil || !bytes.Equal(b, data) {
		t.Fatal("unexpected decrypted contents", err)
	}
	q, err := owner.QuotePathForTerm(path, true)
	if err != nil {
		t.Fatal(err)
	}
	next, err := owner.RequoteStorage(q.Token, false)
	if err != nil || next.UntilDeleted || next.Price != monthly.Price {
		t.Fatal("cannot return to monthly", err)
	}
	if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.RequoteStorage(next.Token, true); err == nil {
		t.Fatal("source changed after quote")
	}
}

func TestChangedPriceReleasesStagedApproval(t *testing.T) {
	owner := runningServiceForEconomy(t, "ibr-lab-dual-reprice-unit", time.Now(), ledger.DualEconomyVersion)
	file := fileRecord{ID: "staged-file", Price: "0.00000004", PaymentNonce: 1, PendingUpload: &ledger.Transaction{Nonce: 1}}
	file.Lease.LogicalBytes = 10000
	file.Lease.EndSlot = 100
	owner.mu.Lock()
	owner.files[file.ID] = file
	owner.mu.Unlock()
	if !owner.storagePaymentPending() {
		t.Fatal("missing reservation")
	}
	owner.advanceStorageQueue(context.Background(), "")
	owner.mu.Lock()
	got := owner.files[file.ID]
	owner.mu.Unlock()
	if !got.NeedsQuote || got.PendingUpload != nil || owner.storagePaymentPending() {
		t.Fatal("stale fee still blocking wallet")
	}
	if owner.ledger.Nonce(owner.wallet.Address()) != 0 {
		t.Fatal("payment was signed again")
	}
}
