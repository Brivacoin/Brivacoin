package app

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/parcel"
)

// A record from an older release may have reached its recipient without an
// acknowledgement. Keep only its retry metadata while the recipient is offline.
func TestParcelRecallPreservesPendingRequest(t *testing.T) {
	sender := runningServiceForChain(t, "ibr-lab-recall")
	recipient := followerService(t, sender)
	contact, err := recipient.rpc.Contact()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := parcel.Seal(contact, sender.wallet.PublicKey(), sender.wallet.Sign, parcel.Payload{Text: "withdraw this message"})
	if err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewPrivateDelivery(sender.cfg.Network.Ledger, sender.wallet, recipient.wallet.Address(), parcel.Commitment(raw), uint64(len(raw)), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	id := tx.ID()
	original := paidParcel{Contact: contact, Raw: raw, Tx: tx, Unsent: true}
	if err := sender.outboxWrite(id, original); err != nil {
		t.Fatal(err)
	}
	if err := sender.DeleteOutboxParcel(id); err == nil {
		t.Fatal("deleted a sender copy still required for delivery")
	}
	if status, err := sender.RecallParcel(id); err != nil || status != "Cancelled before delivery" {
		t.Fatalf("cancel unsent: %q %v", status, err)
	}
	original.Unsent = false
	original.Delivered = true
	if err := sender.outboxWrite(id, original); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := sender.DeleteOutboxParcel(id); err != nil {
			t.Fatal("local sender deletion or retry failed", err)
		}
	}
	if items, err := sender.Outbox(); err != nil || len(items) != 0 {
		t.Fatal("deleted sent copy remained in outbox", err)
	}
	original.Delivered = false
	if err := sender.outboxWrite(id, original); err != nil {
		t.Fatal(err)
	}
	if err := recipient.Close(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		status, err := sender.RecallParcel(id)
		if err != nil || status != "Recall pending" {
			t.Fatalf("offline recall: %q %v", status, err)
		}
		if _, err := os.Stat(filepath.Join(sender.outboxPath(), id+".enc")); !os.IsNotExist(err) {
			t.Fatalf("old outbox envelope remains: %v", err)
		}
		saved, err := sender.outboxRead(id)
		if err != nil || !saved.RecallPending || len(saved.Raw) != 0 {
			t.Fatalf("recall queue was not persisted without content: %v", err)
		}
		if err := sender.DeleteOutboxParcel(id); err == nil {
			t.Fatal("local sender deletion cancelled pending authenticated recall")
		}
		if i == 0 {
			// Crash residue left between writing the marker and unlinking.
			if err := sender.outboxWrite(id, original); err != nil {
				t.Fatal(err)
			}
			items, err := sender.Outbox()
			if err != nil || len(items) != 1 || !items[0].RecallPending {
				t.Fatalf("ambiguous state after crash recovery: %v %v", items, err)
			}
		}
	}
}

// The relay and the recipient need not be reachable in the same retry. The
// sender must report exactly which acknowledgements it has, even on restart.
func TestRecallRetainsMailboxProgressUntilRecipientCanConfirm(t *testing.T) {
	relay := runningServiceForChainAt(t, "ibr-lab-recall-progress", time.Now().Add(-4*time.Minute))
	sender := followerService(t, relay)
	recipient := followerService(t, relay)
	contact, err := recipient.rpc.Contact()
	if err != nil {
		t.Fatal(err)
	}
	hosts := []string{relay.node.ID()}
	raw, err := parcel.SealForHosts(contact, sender.wallet.PublicKey(), sender.wallet.Sign, parcel.Payload{Text: "offline delivery"}, hosts)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewPrivateDelivery(sender.cfg.Network.Ledger, sender.wallet, recipient.wallet.Address(), parcel.Commitment(raw), uint64(len(raw)), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	id := tx.ID()
	for slot := uint64(0); slot < 2; slot++ {
		var txs []ledger.Transaction
		var weights []ledger.HostWeight
		if slot == 0 {
			weights = []ledger.HostWeight{{Address: sender.wallet.Address(), Bytes: 4 << 20}}
		} else {
			txs = []ledger.Transaction{tx}
		}
		b, err := relay.ledger.MakeBlock(slot, txs, weights)
		if err != nil {
			t.Fatal(err)
		}
		if err = b.Sign(relay.wallet); err != nil {
			t.Fatal(err)
		}
		for _, target := range []*Service{relay, sender} {
			if err = target.ledger.ApplyBlock(b, time.Now()); err != nil {
				t.Fatal(err)
			}
		}
	}
	// The recipient is behind the network and cannot yet sign a receipt.
	if err := sender.rpc.DepositMail(t.Context(), hosts[0], id, contact, raw); err != nil {
		t.Fatal(err)
	}
	if relay.vault.Stats().Shards != 1 {
		t.Fatal("the temporary copy was not stored")
	}
	if err := sender.outboxWrite(id, paidParcel{Tx: tx, Contact: contact, Custodians: hosts, Escrowed: true}); err != nil {
		t.Fatal(err)
	}
	if status, err := sender.RecallParcel(id); err != nil || status != recallMailboxCleared {
		t.Fatalf("unexpected mailbox recall result %q %v", status, err)
	}
	if relay.vault.Stats().Shards != 0 {
		t.Fatal("the temporary copy was not released")
	}
	p, err := sender.outboxRead(id)
	if err != nil || !p.RecallPending || p.RecallAcknowledged || !p.allMailboxesCleared() || len(p.Raw) != 0 {
		t.Fatalf("recall progress was not preserved correctly: %v", err)
	}
	if rows, err := sender.Outbox(); err != nil || len(rows) != 1 || rows[0].Status != recallMailboxCleared || !rows[0].RecallPending {
		t.Fatalf("incorrect outbox status %v %v", rows, err)
	}
	if err := relay.Close(); err != nil {
		t.Fatal(err)
	}
	for height := uint64(1); height <= sender.ledger.Height(); height++ {
		b, ok := sender.ledger.BlockAt(height)
		if !ok {
			t.Fatal("missing test block")
		}
		if err := recipient.ledger.ApplyBlock(b, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if cursor := sender.retryParcelRecall(t.Context(), ""); cursor != id {
		t.Fatalf("recall worker skipped the saved marker %q", cursor)
	}
	if items, err := sender.Outbox(); err != nil || len(items) != 0 {
		t.Fatalf("automatic recall did not complete with the relay offline %v %v", items, err)
	}
	if items, err := recipient.ParcelInbox(); err != nil || len(items) != 0 {
		t.Fatalf("recalled parcel reached recipient %v %v", items, err)
	}
}

func TestRecallProgressRequiresEveryCustodian(t *testing.T) {
	p := paidParcel{RecallPending: true, Custodians: []string{"one", "two"}, RecallCleared: []string{"one"}}
	if p.recallStatus() != "Recall pending" {
		t.Fatal("a single confirmed mailbox was treated as complete")
	}
	p.RecallAcknowledged = true
	if p.recallStatus() != recallRecipientConfirmed {
		t.Fatal("recipient acknowledgement masked an outstanding mailbox")
	}
	p.RecallCleared = append(p.RecallCleared, "two")
	if p.recallStatus() != "Recalled" {
		t.Fatal("all mailboxes and recipient acknowledged")
	}
}
