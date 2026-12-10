package rewards

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
)

func TestDualLeasesSameWalletRestartExpiryAndDeletion(t *testing.T) {
	f := newRewardFixture(t)
	owner := f.hosts[0].wallet
	leases := []Lease{f.lease(t, owner, 10000, f.hosts[1:2]), f.lease(t, owner, 20000, f.hosts[2:3])}
	f.chain.EconomyVersion = ledger.DualEconomyVersion
	f.chain.ChainID = policy.PublicBetaPrefix + "dual-pricing"
	chain, err := ledger.New(f.chain)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(0, 0)
	grant, err := chain.MakeWelcomeBlock(chain.NextWelcomeSlot(), owner.Address())
	if err != nil {
		t.Fatal(err)
	}
	if err := grant.Sign(f.validator); err != nil {
		t.Fatal(err)
	}
	if err := chain.ApplyBlock(grant, clock); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg := f.cfg
	cfg.Ledger, cfg.LedgerPath, cfg.StatePath = chain, filepath.Join(dir, "ledger.json"), filepath.Join(dir, "engine.enc")
	cfg.Now = func() time.Time { return clock }
	engine, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tick := func(at time.Duration) Result {
		t.Helper()
		clock = time.Unix(0, 0).Add(at)
		r, err := engine.Tick(context.Background(), clock)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	remaining := ledger.WelcomeAmount
	for i := range leases {
		l := &leases[i]
		l.ChainID, l.GenesisID = f.chain.ChainID, ""
		l.UntilDeleted = i == 1
		l.EndSlot = f.chain.LeaseEndForTerm(l.StartSlot, l.UntilDeleted)
		if err := l.Sign(f.chain, owner); err != nil {
			t.Fatal(err)
		}
		fee, err := chain.StoragePriceForTerm(l.LogicalBytes, l.UntilDeleted)
		if err != nil {
			t.Fatal(err)
		}
		nonce := uint64(i + 1)
		bad, err := ledger.NewStoragePaymentForTerm(f.chain, owner, fee, nonce, l.ID, l.Weights(), l.LogicalBytes, !l.UntilDeleted)
		if err != nil || engine.Register(*l, bad) == nil {
			t.Fatalf("wrong payment term accepted: %v", err)
		}
		tx, err := ledger.NewStoragePaymentForTerm(f.chain, owner, fee, nonce, l.ID, l.Weights(), l.LogicalBytes, l.UntilDeleted)
		if err != nil {
			t.Fatal(err)
		}
		if err := engine.Register(*l, tx); err != nil {
			t.Fatal(err)
		}
		if err := engine.Register(*l, tx); err != nil {
			t.Fatal(err)
		}
		r := tick(time.Duration(nonce) * 20 * time.Second)
		remaining -= fee
		if r.SettledTransactions != 1 || chain.Balance(owner.Address()) != remaining {
			t.Fatal("bad settlement or fee charged twice")
		}
	}
	if n := leases[0].EndSlot * uint64(f.chain.SlotSeconds()); n != 30*24*3600 {
		t.Fatal("incorrect monthly lease duration", n)
	}
	engine, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := tick(31 * 24 * time.Hour)
	if r.SettledTransactions != 0 || r.VerifiedBytes != leases[1].LogicalBytes+16 || chain.Nonce(owner.Address()) != 2 {
		t.Fatal("unexpected expiry or recurring charge", r)
	}
	if _, err := engine.RevokeStorage(owner.Address(), leases[1]); err != nil {
		t.Fatal(err)
	}
	r = tick(32 * 24 * time.Hour)
	if r.VerifiedBytes != 0 || chain.Balance(owner.Address()) != remaining {
		t.Fatal("revoked storage still active or charged")
	}
}
