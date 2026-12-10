package chainnet

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/parcel"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/rewards"
)

func TestFastLabCoinAndEncryptedAttachmentRoundTrip(t *testing.T) {
	authority, user := freshWallet(t), freshWallet(t)
	genesis := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	cfg := ledger.Config{ChainID: "ibr-lab-delivery-test", GenesisTime: genesis.Unix(), ValidatorPublicKey: authority.PublicKey()}
	a, err := ledger.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ledger.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	an := rpcNode(t, authority, nil)
	bn := rpcNode(t, user, an.Addresses()[:1])
	ap, bp := filepath.Join(t.TempDir(), "ledger.json"), filepath.Join(t.TempDir(), "ledger.json")
	eng, err := rewards.New(rewards.Config{Ledger: a, Signer: authority, Verifier: unusedProofVerifier{}, LedgerPath: ap, Now: func() time.Time { return genesis }})
	if err != nil {
		t.Fatal(err)
	}
	server, err := New(an, authority, a, eng, ap)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	client, err := New(bn, user, b, nil, bp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for _, s := range []*Service{server, client, client} {
		if err := s.RequestWelcome(ctx, an.ID()); err != nil {
			t.Fatal(err)
		}
	}
	if a.Balance(authority.Address()) != 10*ledger.AtomsPerIBR || b.Balance(user.Address()) != 10*ledger.AtomsPerIBR || a.Snapshot().Minted != 20*ledger.AtomsPerIBR {
		t.Fatal("invalid or repeated faucet grant")
	}
	tx, err := ledger.NewTransfer(cfg, user, authority.Address(), ledger.AtomsPerIBR, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.Submit(ctx, an.ID(), tx); err != nil {
		t.Fatal(err)
	}
	if _, err = eng.Tick(ctx, genesis.Add(10*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Sync(ctx, an.ID()); err != nil {
		t.Fatal(err)
	}
	if b.Balance(user.Address()) != 9*ledger.AtomsPerIBR || b.Balance(authority.Address()) != 11*ledger.AtomsPerIBR {
		t.Fatal("coin transfer did not settle")
	}
	contact, err := client.ResolveContact(ctx, authority.Address())
	if err != nil {
		t.Fatal(err)
	}
	if len(contact.Addresses) != 0 {
		t.Fatal("contact leaked routing hints")
	}
	file := bytes.Repeat([]byte("Brivacoin test attachment. No personal information.\n"), 2048)
	payload := parcel.Payload{Text: "Signed encrypted test delivery", Name: "test.txt", File: file}
	raw, err := parcel.Seal(contact, user.PublicKey(), user.Sign, payload)
	if err != nil {
		t.Fatal(err)
	}
	fee, err := policy.ParcelFee(uint64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	gift := ledger.AtomsPerIBR / 10
	pay, err := ledger.NewPrivateDelivery(cfg, user, authority.Address(), parcel.Commitment(raw), uint64(len(raw)), gift, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err = client.Deliver(ctx, contact, pay.ID(), raw); err == nil {
		t.Fatal("delivery before payment was accepted")
	}
	if _, err = client.Submit(ctx, an.ID(), pay); err != nil {
		t.Fatal(err)
	}
	if _, err = eng.Tick(ctx, genesis.Add(20*time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = client.Sync(ctx, an.ID()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err = client.Deliver(ctx, contact, pay.ID(), raw); err != nil {
			t.Fatal(err)
		}
	}
	items, err := server.Inbox()
	if err != nil || len(items) != 1 {
		t.Fatalf("missing or duplicate inbox item: %v", err)
	}
	received, err := server.ReadParcel(pay.ID())
	if err != nil || received.Text != payload.Text || received.Name != payload.Name || !bytes.Equal(received.File, file) {
		t.Fatalf("decrypted attachment differs: %v", err)
	}
	if _, err = client.ReadParcel(pay.ID()); err == nil {
		t.Fatal("sender's inbox could open recipient parcel")
	}
	raw[len(raw)-1] ^= 1
	if err = client.Deliver(ctx, contact, pay.ID(), raw); err == nil {
		t.Fatal("modified paid envelope accepted")
	}
	wantSender, wantRecipient := 9*ledger.AtomsPerIBR-gift-ledger.Amount(fee), 11*ledger.AtomsPerIBR+gift
	if b.Balance(user.Address()) != wantSender || a.Balance(authority.Address()) != wantRecipient || a.Totals().Burned != ledger.Amount(fee) || a.Totals().Minted != 20*ledger.AtomsPerIBR {
		t.Fatal("incorrect fee, gift or supply")
	}
	reopened, err := ledger.LoadAt(bp, cfg, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Balance(user.Address()) != wantSender || reopened.Balance(authority.Address()) != wantRecipient {
		t.Fatal("confirmed balances not durable")
	}
}
