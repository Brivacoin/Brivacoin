package chainnet

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/parcel"
	"brivacoin.local/ibr/pkg/storage"
)

func TestOfflinePaidMailboxAndRecall(t *testing.T) {
	f := newRPCFixture(t)
	ctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	require := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	v, err := storage.Create(filepath.Join(t.TempDir(), "shared.vault"), 4*storage.MinCapacity)
	require(err)
	t.Cleanup(func() { _ = v.Close() })
	cw := freshWallet(t)
	secret, err := cw.DeriveKey("p2p-test", nil)
	require(err)
	cn, err := p2p.New(ctx, p2p.Config{Vault: v, Identity: secret[:], Network: "ledger-rpc-tests", AllowPrivate: true, Listen: []string{"/ip4/127.0.0.1/tcp/0"}, Bootstrap: f.client.Node.Addresses()[:1]})
	require(err)
	t.Cleanup(func() { _ = cn.Close() })
	l, err := ledger.New(f.cfg)
	require(err)
	custodyPath := filepath.Join(t.TempDir(), "ledger.json")
	custody, err := New(cn, cw, l, nil, custodyPath)
	require(err)
	t.Cleanup(custody.Close)
	recipient := freshWallet(t)
	recipientLedger, err := ledger.New(f.cfg)
	require(err)
	recipientPath := filepath.Join(t.TempDir(), "ledger.json")
	rn := rpcNode(t, recipient, cn.Addresses()[:1])
	r, err := New(rn, recipient, recipientLedger, nil, recipientPath)
	require(err)
	t.Cleanup(r.Close)
	c, err := r.Contact()
	require(err)
	_, err = r.call(ctx, cn.ID(), request{Method: "announce-contact", MailContact: &c})
	require(err)
	forged := c
	forged.PeerID = cn.ID()
	if err = custody.cacheContact(forged); err == nil {
		t.Fatal("forged directory record")
	}
	r.Close()
	require(rn.Close())
	offline, err := f.client.ResolveContact(ctx, recipient.Address())
	require(err)
	if !bytes.Equal(offline.Signature, c.Signature) {
		t.Fatal("bad offline lookup")
	}
	b, err := f.server.Ledger.MakeBlock(0, nil, []ledger.HostWeight{{Address: f.user.Address(), Bytes: 4 << 20}})
	require(err)
	require(b.Sign(f.validator))
	require(f.server.Ledger.ApplyBlock(b, time.Now()))
	_, err = f.client.Sync(ctx, f.server.Node.ID())
	require(err)
	var ids []string
	for i := 1; i <= 2; i++ {
		payload := parcel.Payload{Text: "Message", Name: "example.bin", File: []byte("Confidential attachment")}
		hosts := f.client.MailHosts(ctx, c.PeerID, payload.EstimatedWireBytes())
		if len(hosts) != 1 || hosts[0] != cn.ID() {
			t.Fatal("unexpected custody host selection", hosts)
		}
		if len(f.client.MailHosts(ctx, c.PeerID, 20*storage.ShardSize)) != 0 {
			t.Fatal("insufficient capacity advertised")
		}
		raw, err := parcel.SealForHosts(offline, f.user.PublicKey(), f.user.Sign, payload, hosts)
		require(err)
		tx, err := ledger.NewPrivateDelivery(f.cfg, f.user, recipient.Address(), parcel.Commitment(raw), uint64(len(raw)), 0, uint64(i))
		require(err)
		id := tx.ID()
		ids = append(ids, id)
		if err = custody.acceptCustody(id, raw, c); err == nil {
			t.Fatal("unpaid custody")
		}
		block, e := f.server.Ledger.MakeBlock(uint64(i), []ledger.Transaction{tx}, nil)
		require(e)
		require(block.Sign(f.validator))
		require(f.server.Ledger.ApplyBlock(block, time.Now()))
		_, err = f.client.Sync(ctx, f.server.Node.ID())
		require(err)
		for h := l.Height() + 1; h <= f.server.Ledger.Height(); h++ {
			block, _ := f.server.Ledger.BlockAt(h)
			require(l.ApplyBlock(block, time.Now()))
		}
		if err = f.client.acceptCustody(id, raw, c); err == nil {
			t.Fatal("unauthorized host accepted mail")
		}
		if i == 1 {
			// A clean installation can receive a signed recall before a delayed deposit
			// reaches its commit step. Restarting the service cannot erase that decision.
			dir := filepath.Join(t.TempDir(), "ledger.json")
			incoming := &Service{Node: cn, Ledger: l, LedgerPath: dir, wallet: cw}
			sig := f.user.Sign(recallBytes("recall", GenesisID(f.cfg), id))
			if got := incoming.mailRecall(&parcelRecallRequest{ID: id, Signature: sig}); got.Accepted != "absent" {
				t.Fatal("recall-before-deposit not acknowledged", got.Error)
			}
			incoming = &Service{Node: cn, Ledger: l, LedgerPath: dir, wallet: cw}
			if err = incoming.acceptCustody(id, raw, c); err == nil {
				t.Fatal("late deposit revived recalled content")
			}
		}
		require(f.client.DepositMail(ctx, cn.ID(), id, c, raw))
		require(f.client.DepositMail(ctx, cn.ID(), id, c, raw))
		if v.Stats().Shards != i {
			t.Fatal("quota accounting after deposit", v.Stats())
		}
		if f.client.DeliveredMail(ctx, id, c, []string{cn.ID()}) {
			t.Fatal("custody reported as delivery")
		}
	}
	bad := custody.mailRecall(&parcelRecallRequest{ID: ids[1], Signature: cw.Sign(recallBytes("recall", GenesisID(f.cfg), ids[1]))})
	if bad.Error == "" {
		t.Fatal("forged custody recall")
	}
	require(f.client.RecallMailHost(ctx, cn.ID(), ids[1]))
	if v.Stats().Shards != 1 {
		t.Fatal("recall failed to free storage")
	}
	// Stop the sender and restart the custodian before the receiver reconnects.
	f.client.Close()
	require(f.client.Node.Close())
	custody.Close()
	custody, err = New(cn, cw, l, nil, custodyPath)
	require(err)
	t.Cleanup(custody.Close)
	for h := uint64(1); h <= f.server.Ledger.Height(); h++ {
		block, _ := f.server.Ledger.BlockAt(h)
		require(recipientLedger.ApplyBlock(block, time.Now()))
	}
	key, err := recipient.DeriveKey("p2p-test", nil)
	require(err)
	rn, err = p2p.New(ctx, p2p.Config{Identity: key[:], Network: "ledger-rpc-tests", AllowPrivate: true, Listen: []string{"/ip4/127.0.0.1/tcp/0"}, Bootstrap: cn.Addresses()[:1], RetryBootstrap: true})
	require(err)
	t.Cleanup(func() { _ = rn.Close() })
	r, err = New(rn, recipient, recipientLedger, nil, recipientPath)
	require(err)
	t.Cleanup(r.Close)

	// No sender and no manual retry. Wait for the custodian's own delivery loop.
	for v.Stats().Shards != 0 || custody.mailReceipt(ids[1]).Error != "" {
		select {
		case <-ctx.Done():
			t.Fatal("background mail delivery timed out")
		case <-time.After(20 * time.Millisecond):
		}
	}
	got, err := r.ReadParcel(ids[0])
	require(err)
	if got.Text != "Message" || string(got.File) != "Confidential attachment" {
		t.Fatal("incorrect payload")
	}
	if _, err = r.ReadParcel(ids[1]); err == nil {
		t.Fatal("recalled mail delivered")
	}
	if v.Stats().Shards != 0 {
		t.Fatal("ciphertext still retained")
	}
	_, err = custody.signedMailReceipt(ctx, cn.ID(), ids[0], "delivered", c)
	require(err)
	_, err = custody.signedMailReceipt(ctx, cn.ID(), ids[1], "recall-ack", c)
	require(err)
	r.Close()
	require(rn.Close())
	if !custody.RecalledMail(ctx, ids[1], c, []string{cn.ID()}) || custody.RecalledMail(ctx, ids[0], c, []string{cn.ID()}) {
		t.Fatal("wrong signed recall status with recipient offline")
	}
}

func TestMailRetryClock(t *testing.T) {
	at := time.Unix(1000, 0)
	last := mailAttempt{at: at}
	if MailRetryInterval != 60*time.Second || last.due(at.Add(59*time.Second), false, false) || !last.due(at.Add(60*time.Second), false, false) {
		t.Fatal("offline mailbox must retry at one minute")
	}
	if !last.due(at.Add(1*time.Second), true, false) || !last.due(at.Add(1*time.Second), false, true) {
		t.Fatal("recipient reconnect or recall should not have to wait")
	}
}

func TestMailHostsRetryBusySingleRelay(t *testing.T) {
	f := newRPCFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	v, err := storage.Create(filepath.Join(t.TempDir(), "shared.vault"), storage.MinCapacity)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	w := freshWallet(t)
	key, err := w.DeriveKey("p2p-test", nil)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := p2p.New(ctx, p2p.Config{Vault: v, Identity: key[:], Network: "ledger-rpc-tests", AllowPrivate: true, Listen: []string{"/ip4/127.0.0.1/tcp/0"}, Bootstrap: f.client.Node.Addresses()[:1]})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	l, err := ledger.New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	rpc, err := New(relay, w, l, nil, filepath.Join(t.TempDir(), "ledger.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer rpc.Close()
	// The first capacity probe races an occupied ledger RPC pool.
	for i := 0; i < cap(rpc.semaphore); i++ {
		rpc.semaphore <- struct{}{}
	}
	ready := make(chan struct{})
	go func() {
		defer close(ready)
		time.Sleep(180 * time.Millisecond)
		for i := 0; i < cap(rpc.semaphore); i++ {
			<-rpc.semaphore
		}
	}()
	hosts := f.client.MailHosts(ctx, f.server.Node.ID(), 1234)
	<-ready
	if len(hosts) != 1 || hosts[0] != relay.ID() {
		t.Fatalf("lost a capable relay after transient load: %v", hosts)
	}
}
