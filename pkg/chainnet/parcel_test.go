package chainnet

import (
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/parcel"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPaidDirectDeliveryAcrossPeers(t *testing.T) {
	f := newRPCFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	recipient := freshWallet(t)
	l, e := ledger.New(f.cfg)
	if e != nil {
		t.Fatal(e)
	}
	n := rpcNode(t, recipient, f.server.Node.Addresses()[:1])
	r, e := New(n, recipient, l, nil, filepath.Join(t.TempDir(), "ledger.json"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(r.Close)
	b, e := f.server.Ledger.MakeBlock(0, nil, []ledger.HostWeight{{Address: f.user.Address(), Bytes: 4 << 20}})
	if e != nil {
		t.Fatal(e)
	}
	if e = b.Sign(f.validator); e != nil {
		t.Fatal(e)
	}
	if e = f.server.Ledger.ApplyBlock(b, time.Now()); e != nil {
		t.Fatal(e)
	}
	if _, e = f.client.Sync(ctx, f.server.Node.ID()); e != nil {
		t.Fatal(e)
	}
	c, e := r.Contact()
	if e != nil {
		t.Fatal(e)
	}
	raw, e := parcel.Seal(c, f.user.PublicKey(), f.user.Sign, parcel.Payload{Text: "message"})
	if e != nil {
		t.Fatal(e)
	}
	tx, e := ledger.NewPrivateDelivery(f.cfg, f.user, recipient.Address(), parcel.Commitment(raw), uint64(len(raw)), 0, 1)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.client.Deliver(ctx, c, tx.ID(), raw); e == nil {
		t.Fatal("unconfirmed delivery accepted")
	}
	if _, e = f.client.Submit(ctx, f.server.Node.ID(), tx); e != nil {
		t.Fatal(e)
	}
	if _, e = f.engine.Tick(ctx, time.Now()); e != nil {
		t.Fatal(e)
	}
	if _, e = f.client.Sync(ctx, f.server.Node.ID()); e != nil {
		t.Fatal(e)
	}
	if _, e = r.Sync(ctx, f.server.Node.ID()); e != nil {
		t.Fatal(e)
	}
	// Simulate an active attachment from this peer occupying the large receiver.
	r.parcelReceiveMu.Lock()
	r.mu.Lock()
	r.parcelIngress[f.client.Node.Host().ID()] = true
	r.mu.Unlock()
	errShort := f.client.Deliver(ctx, c, tx.ID(), raw)
	r.mu.Lock()
	delete(r.parcelIngress, f.client.Node.Host().ID())
	r.mu.Unlock()
	r.parcelReceiveMu.Unlock()
	if errShort != nil {
		t.Fatal("short message blocked behind bulk transfer", errShort)
	}
	for i := 0; i < 2; i++ {
		if e = f.client.Deliver(ctx, c, tx.ID(), raw); e != nil {
			t.Fatal(e)
		}
	}
	items, e := r.Inbox()
	if e != nil || len(items) != 1 {
		t.Fatal("missing or duplicate delivery", e)
	}
	p, e := r.ReadParcel(tx.ID())
	if e != nil || p.Text != "message" {
		t.Fatal("decryption failed", e)
	}
	// A validator, recipient or third party cannot withdraw the sender's content.
	bad := &parcelRecallRequest{ID: tx.ID(), Signature: recipient.Sign(recallBytes("recall", GenesisID(f.cfg), tx.ID()))}
	if r.acceptRecall(bad).Error == "" {
		t.Fatal("recipient signature accepted as sender recall")
	}
	if _, e = r.ReadParcel(tx.ID()); e != nil {
		t.Fatal("forged recall changed inbox", e)
	}
	for i := 0; i < 2; i++ {
		if e = r.DeleteInboxParcel(tx.ID()); e != nil {
			t.Fatal("local inbox deletion or retry failed", e)
		}
	}
	// Recreate a stale envelope to simulate interruption after the marker write.
	if e = os.WriteFile(filepath.Join(r.inboxPath(), tx.ID()+".parcel"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = r.ReadParcel(tx.ID()); e == nil {
		t.Fatal("local deletion ignored after interrupted cleanup")
	}
	if e = f.client.Deliver(ctx, c, tx.ID(), raw); e != nil {
		t.Fatal("recipient failed to acknowledge a duplicate of the locally deleted delivery", e)
	}
	if items, e = r.Inbox(); e != nil || len(items) != 0 {
		t.Fatal("local deletion was undone by redelivery", e)
	}
	if _, e = os.Stat(filepath.Join(r.inboxPath(), tx.ID()+".parcel")); !os.IsNotExist(e) {
		t.Fatal("locally deleted encrypted attachment was retained", e)
	}
	for i := 0; i < 2; i++ {
		if e = f.client.RecallParcel(ctx, c, tx); e != nil {
			t.Fatal("recall or retry failed", e)
		}
	}
	if _, e = os.Stat(filepath.Join(r.inboxPath(), tx.ID()+".parcel")); !os.IsNotExist(e) {
		t.Fatal("recalled inbox envelope remains", e)
	}
	if list, err := r.Inbox(); err != nil || len(list) != 0 {
		t.Fatal("recalled message remains visible", err)
	}
	// Simulate restart after the tombstone was saved, before the unlink.
	if e = os.WriteFile(filepath.Join(r.inboxPath(), tx.ID()+".parcel"), raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = r.ReadParcel(tx.ID()); e == nil {
		t.Fatal("read ignored durable recall")
	}
	if e = f.client.Deliver(ctx, c, tx.ID(), raw); e == nil {
		t.Fatal("recalled delivery replayed")
	}
	raw[0] ^= 1
	if e = f.client.Deliver(ctx, c, tx.ID(), raw); e == nil {
		t.Fatal("mutated parcel accepted")
	}
}

// Both wallets initially know only the same bootstrap. The recipient has no
// storage vault and joins after the sender's bootstrap exchange has returned.
func TestLookupNewWalletContactThroughSharedPeer(t *testing.T) {
	f := newRPCFixture(t)
	recipient := freshWallet(t)
	chain, err := ledger.New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	node := rpcNode(t, recipient, f.server.Node.Addresses()[:1])
	service, err := New(node, recipient, chain, nil, filepath.Join(t.TempDir(), "ledger.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(service.Close)
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	contact, err := f.client.ResolveContact(ctx, recipient.Address())
	if err != nil {
		t.Fatal(err)
	}
	if contact.PeerID != node.ID() || len(contact.Addresses) != 0 || contact.Verify(GenesisID(f.cfg)) != nil {
		t.Fatal("contact did not bind the recipient to an address-free signed identity")
	}
}
