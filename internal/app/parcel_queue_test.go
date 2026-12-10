package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIndependentQuotesAndQueuedPayments(t *testing.T) {
	receiver := runningServiceForChainAt(t, "ibr-lab-delivery-queue", time.Now().Add(-4*time.Minute))
	sender := followerService(t, receiver)
	discoverAppHosts(t, sender, []*Service{receiver})
	ctx := context.Background()
	if err := sender.rpc.RequestWelcome(ctx, receiver.node.ID()); err != nil {
		t.Fatal(err)
	}
	quote := func(text string) ParcelQuote {
		t.Helper()
		q, e := sender.PrepareParcel(receiver.wallet.Address(), text, "", "0.1")
		if e != nil {
			t.Fatal(e)
		}
		return q
	}
	first, second, third := quote("first"), quote("second"), quote("cancelled")
	p1, e := sender.PayParcel(first.Token)
	if e != nil {
		t.Fatal(e)
	}
	p2, e := sender.PayParcel(second.Token)
	if e != nil {
		t.Fatal(e)
	}
	p3, e := sender.PayParcel(third.Token)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = sender.PayParcel(second.Token); e == nil {
		t.Fatal("quote reused")
	}
	if _, e = sender.RecallParcel(p3.TxID); e != nil {
		t.Fatal(e)
	}
	if _, e = sender.queuedDelivery(p3.TxID); !os.IsNotExist(e) {
		t.Fatal("unsigned draft survived cancel", e)
	}
	if _, e = sender.queuedDelivery(p2.TxID); e != nil {
		t.Fatal(e)
	}
	now := time.Now().Add(-time.Duration(receiver.cfg.Network.Ledger.SlotSeconds()) * time.Second)
	if _, e = receiver.engine.Tick(ctx, now); e != nil {
		t.Fatal(e)
	}
	if _, e = sender.RetryParcel(p1.TxID); e != nil {
		t.Fatal(e)
	}
	// Simulate a restart between persisting the signed payment and deleting
	// its unsigned draft. Retrying must retain the original nonce and fee.
	path := filepath.Join(sender.outboxPath(), p2.TxID+".queue")
	draft, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = sender.RetryParcel(p2.TxID); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, draft, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = sender.RetryParcel(p2.TxID); e != nil {
		t.Fatal(e)
	}
	items, e := sender.Outbox()
	if e != nil || len(items) != 2 {
		t.Fatal("duplicate or missing payment", items, e)
	}
	if _, e = receiver.engine.Tick(ctx, now.Add(time.Duration(receiver.cfg.Network.Ledger.SlotSeconds())*time.Second)); e != nil {
		t.Fatal(e)
	}
	for _, p := range items {
		if _, e = sender.RetryParcel(p.ID); e != nil {
			t.Fatal(e)
		}
	}
	inbox, e := receiver.ParcelInbox()
	if e != nil || len(inbox) != 2 {
		t.Fatal("deliveries missing", inbox, e)
	}
	if n := receiver.ledger.Nonce(sender.wallet.Address()); n != 2 {
		t.Fatal("expected exactly two signed payments", n)
	}
}

func TestBackgroundDeliversWithoutAnOpenComposer(t *testing.T) {
	receiver := runningServiceForChainAt(t, "ibr-lab-background-outbox", time.Now().Add(-time.Minute))
	sender := followerService(t, receiver)
	discoverAppHosts(t, sender, []*Service{receiver})
	ctx := t.Context()
	if err := sender.rpc.RequestWelcome(ctx, receiver.node.ID()); err != nil {
		t.Fatal(err)
	}
	q, err := sender.PrepareParcel(receiver.wallet.Address(), "automatic delivery", "", "")
	if err != nil {
		t.Fatal(err)
	}
	p, err := sender.PayParcel(q.Token)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = receiver.engine.Tick(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	sender.wg.Add(1)
	go sender.deliverPending(sender.ctx)
	end := time.NewTimer(18 * time.Second)
	defer end.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-end.C:
			t.Fatal("background worker did not obtain a delivery acknowledgement")
		case <-tick.C:
			items, err := sender.Outbox()
			if err != nil {
				t.Fatal(err)
			}
			if len(items) == 1 && items[0].ID == p.TxID && items[0].Status == "Delivered" {
				got, err := receiver.ParcelInbox()
				if err != nil || len(got) != 1 {
					t.Fatal(got, err)
				}
				return
			}
		}
	}
}

// A second UI approval can race the first while both synchronize the ledger.
// The durable envelope must be created only once, even during another upload.
func TestConcurrentParcelApprovalUsesOneNonce(t *testing.T) {
	receiver := runningServiceForChainAt(t, "ibr-lab-parcel-race", time.Now().Add(-4*time.Minute))
	sender := followerService(t, receiver)
	discoverAppHosts(t, sender, []*Service{receiver})
	if err := sender.rpc.RequestWelcome(t.Context(), receiver.node.ID()); err != nil {
		t.Fatal(err)
	}
	q, err := sender.PrepareParcel(receiver.wallet.Address(), "concurrent payment", "", "")
	if err != nil {
		t.Fatal(err)
	}
	// Model another transfer holding a session read lock throughout.
	sender.op.RLock()
	defer sender.op.RUnlock()
	start := make(chan struct{})
	accepted := make(chan bool, 2)
	for range 2 {
		go func() {
			<-start
			_, err := sender.PayParcel(q.Token)
			accepted <- err == nil
		}()
	}
	close(start)
	if first, second := <-accepted, <-accepted; first == second {
		t.Fatal("expected exactly one accepted approval")
	}
	items, err := sender.Outbox()
	if err != nil || len(items) != 1 {
		t.Fatalf("unexpected outbox after duplicate approval %v %v", items, err)
	}
	queued, err := sender.outboxRead(items[0].ID)
	if err != nil || queued.Tx.Nonce != 1 {
		t.Fatalf("missing signed payment with first nonce %v", err)
	}
	if _, err = receiver.engine.Tick(t.Context(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err = sender.RetryParcel(items[0].ID); err != nil {
		t.Fatal(err)
	}
	if receiver.ledger.Nonce(sender.wallet.Address()) != 1 {
		t.Fatal("duplicate delivery payment")
	}
	if _, err = receiver.ReadParcel(items[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err = sender.RecallParcel(items[0].ID); err != nil {
		t.Fatal(err)
	}
	if items, err = sender.Outbox(); err != nil || len(items) != 0 {
		t.Fatalf("recall during another transfer did not finish %v %v", items, err)
	}
}
