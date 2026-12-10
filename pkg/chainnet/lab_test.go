package chainnet

import (
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/rewards"
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestFastLabFaucetAndSettlementAcrossPeers(t *testing.T) {
	validator, user := freshWallet(t), freshWallet(t)
	genesis := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	cfg := ledger.Config{ChainID: "ibr-lab-rpc-test", GenesisTime: genesis.Unix(), ValidatorPublicKey: validator.PublicKey()}
	a, e := ledger.New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	b, e := ledger.New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	an := rpcNode(t, validator, nil)
	bn := rpcNode(t, user, an.Addresses()[:1])
	eng, e := rewards.New(rewards.Config{Ledger: a, Signer: validator, Verifier: unusedProofVerifier{}, Now: func() time.Time { return genesis }})
	if e != nil {
		t.Fatal(e)
	}
	server, e := New(an, validator, a, eng, "")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(server.Close)
	client, e := New(bn, user, b, nil, filepath.Join(t.TempDir(), "ledger.json"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(client.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if e = client.RequestWelcome(ctx, an.ID()); e != nil {
		t.Fatal(e)
	}
	if b.Balance(user.Address()) != 10*ledger.AtomsPerIBR {
		t.Fatal("no lab faucet balance")
	}
	if e = client.RequestWelcome(ctx, an.ID()); e != nil {
		t.Fatal(e)
	}
	if a.Snapshot().Minted != 10*ledger.AtomsPerIBR {
		t.Fatal("duplicate claim minted")
	}
	tx, e := ledger.NewTransfer(cfg, user, validator.Address(), ledger.AtomsPerIBR, 1)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = client.Submit(ctx, an.ID(), tx); e != nil {
		t.Fatal(e)
	}
	if _, e = eng.Tick(ctx, genesis.Add(10*time.Second)); e != nil {
		t.Fatal(e)
	}
	if _, e = client.Sync(ctx, an.ID()); e != nil {
		t.Fatal(e)
	}
	if b.Balance(user.Address()) != 9*ledger.AtomsPerIBR || b.Balance(validator.Address()) != ledger.AtomsPerIBR {
		t.Fatal("fast settlement incorrect")
	}
}
