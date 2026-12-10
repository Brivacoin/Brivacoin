package app

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/storage"
)

func TestTransferQueuedBehindUploadAndSharedReservation(t *testing.T) {
	owner := runningServiceForChainAt(t, "ibr-lab-file-transfer-queue", time.Now().Add(-4*time.Minute))
	host := followerService(t, owner)
	discoverAppHosts(t, owner, []*Service{host})
	ctx := t.Context()
	if err := owner.rpc.RequestWelcome(ctx, owner.node.ID()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "one")
	if err := os.WriteFile(path, []byte("one"), 0600); err != nil {
		t.Fatal(err)
	}
	q, err := owner.QuotePath(path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := owner.Upload(q.Token, 0)
	if err != nil {
		t.Fatal(err)
	}
	first := owner.files[f.ID]
	if first.PaymentNonce != 1 {
		t.Fatal(first.Status, first.PaymentNonce)
	}
	to := host.wallet.Address()
	receipt, err := owner.Send(to, "0.2")
	if err != nil || receipt.Status != "Queued locally" {
		t.Fatal(receipt, err)
	}
	if _, err := owner.Send(to, ledger.FormatAmount(owner.ledger.Balance(owner.wallet.Address()))); err == nil {
		t.Fatal("reserved upload and transfer funds reused")
	}
	next, err := owner.Send(to, "0.05")
	if err != nil {
		t.Fatal(err)
	}
	if err = owner.CancelQueuedTransfer(next.TxID); err != nil {
		t.Fatal(err)
	}
	if items := owner.State().PendingTransfers; len(items) != 1 || items[0].ID != receipt.TxID || items[0].TxID != "" {
		t.Fatal(items)
	}
	expected := time.Unix(owner.cfg.Network.Ledger.GenesisTime+int64(first.Lease.StartSlot+1)*owner.cfg.Network.Ledger.SlotSeconds(), 0)
	if wait := time.Until(expected); wait > 0 {
		time.Sleep(wait + 50*time.Millisecond)
	}
	if _, err := owner.engine.Tick(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	tx, err := owner.advanceWalletQueue(ctx, "")
	if err != nil || tx == nil || tx.Nonce != 2 || tx.To != to {
		t.Fatal(tx, err)
	}
	if err := owner.CancelQueuedTransfer(receipt.TxID); err == nil {
		t.Fatal("cancelled an already signed transfer")
	}
	gift, err := owner.PrepareParcel(to, "hi", "", "0.01")
	if err != nil {
		t.Fatal(err)
	}
	delivery, err := owner.PayParcel(gift.Token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.queuedDelivery(delivery.TxID); err != nil {
		t.Fatal("parcel reused direct transfer nonce", err)
	}
}

func TestTransferCrashRecoveryPreservesSignedPayment(t *testing.T) {
	receiver := runningServiceForChainAt(t, "ibr-lab-payment-restart", time.Now().Add(-4*time.Minute))
	sender := followerService(t, receiver)
	discoverAppHosts(t, receiver, []*Service{sender})
	ctx := t.Context()
	if err := sender.rpc.RequestWelcome(ctx, receiver.node.ID()); err != nil {
		t.Fatal(err)
	}
	if _, err := sender.rpc.Sync(ctx, receiver.node.ID()); err != nil {
		t.Fatal(err)
	}
	w, cfg := sender.wallet, sender.cfg
	dest := receiver.wallet.Address()
	sender.fixedNetwork = &cfg.Network // packaged desktops retry discovery across a quick restart
	receipt, _, err := sender.approveTransfer(dest, ledger.AtomsPerIBR/4)
	if err != nil {
		t.Fatal(err)
	}
	// Stop once with an unsigned intent and once immediately after the signed
	// record is flushed, before any submit call can observe the signature.
	restart := func() {
		t.Helper()
		if err := sender.Close(); err != nil {
			t.Fatal(err)
		}
		v, err := storage.Open(filepath.Join(sender.dir, "vault.dat"))
		if err != nil {
			t.Fatal(err)
		}
		l, err := ledger.Load(filepath.Join(sender.dir, "ledger.json"), cfg.Network.Ledger)
		if err != nil {
			t.Fatal(err)
		}
		if err = sender.start(w, cfg, v, l); err != nil {
			t.Fatal(err)
		}
	}
	restart()
	if pending := sender.State().PendingTransfers; len(pending) != 1 || pending[0].ID != receipt || pending[0].TxID != "" {
		t.Fatal(pending)
	}
	tx, err := sender.nextWalletTransaction("")
	if err != nil || tx == nil {
		t.Fatal(tx, err)
	}
	blob, err := os.ReadFile(filepath.Join(sender.dir, "wallet-payments.enc"))
	if err != nil || bytes.Contains(blob, []byte(dest)) || bytes.Contains(blob, []byte(receipt)) {
		t.Fatal("unencrypted wallet queue", err)
	}
	restart()
	discoverAppHosts(t, receiver, []*Service{sender})
	if recovered := sender.State().PendingTransfers; len(recovered) != 1 || recovered[0].TxID != tx.ID() {
		t.Fatal(recovered)
	}
	// Re-submit twice, including after the first acknowledgement. Only one
	// transfer can appear in the confirmed balance.
	deadline := time.Now().Add(20 * time.Second)
	for submissions := 0; submissions < 2; {
		got, err := sender.advanceWalletQueue(ctx, "")
		if err == nil && got != nil {
			if got.ID() != tx.ID() {
				t.Fatalf("replaced approved payment: %s", got.ID())
			}
			submissions++
			continue
		}
		if time.Now().After(deadline) {
			t.Fatalf("wallet did not reconnect to submit original transaction: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := receiver.engine.Tick(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := sender.advanceWalletQueue(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if got := sender.State().PendingTransfers; len(got) != 0 {
		t.Fatal(got)
	}
	if sender.ledger.Nonce(w.Address()) != 1 || sender.ledger.Balance(dest) != ledger.AtomsPerIBR/4 {
		t.Fatal("duplicate or missing transfer")
	}
}

func TestConcurrentTransferApprovalsReserveAtMostBalance(t *testing.T) {
	s := runningServiceForChainAt(t, "ibr-lab-approval-limit", time.Now().Add(-time.Minute))
	if err := s.rpc.RequestWelcome(t.Context(), s.node.ID()); err != nil {
		t.Fatal(err)
	}
	balance := s.ledger.Balance(s.wallet.Address())
	dest := appWallet(t).Address()
	var wg sync.WaitGroup
	results := make(chan error, 8)
	for range cap(results) {
		wg.Add(1)
		go func() { defer wg.Done(); _, _, err := s.approveTransfer(dest, balance/2+1); results <- err }()
	}
	wg.Wait()
	close(results)
	approved := 0
	for err := range results {
		if err == nil {
			approved++
		}
	}
	if approved != 1 || len(s.State().PendingTransfers) != 1 {
		t.Fatal("oversubscribed", approved)
	}
}
