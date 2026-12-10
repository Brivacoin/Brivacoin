package rewards

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
)

func TestBillingTermMatchesSignedGenesis(t *testing.T) {
	f := newRewardFixture(t)
	owner := f.hosts[0].wallet
	monthly := f.lease(t, owner, 10000, f.hosts[:3])
	upfront := f.chain
	upfront.EconomyVersion = ledger.UpfrontEconomyVersion
	permanent := monthly
	permanent.GenesisID = ""
	permanent.EndSlot = upfront.LeaseEndSlot(permanent.StartSlot)
	if err := permanent.Sign(upfront, owner); err != nil || !permanent.UntilDeleted {
		t.Fatalf("invalid upfront lease: %v", err)
	}
	if err := permanent.Verify(f.chain); err == nil {
		t.Fatal("upfront lease accepted under legacy genesis")
	}
	permanent.EndSlot = monthly.EndSlot
	if err := permanent.Sign(upfront, owner); err == nil {
		t.Fatal("expiring upfront lease accepted")
	}
	monthly.EndSlot = upfront.LeaseEndSlot(monthly.StartSlot)
	if err := monthly.Sign(f.chain, owner); err == nil {
		t.Fatal("permanent lease accepted under monthly genesis")
	}
}

func TestUpfrontLeaseSurvivesMonthlyBoundaryAndStopsOnDeletion(t *testing.T) {
	f := newRewardFixture(t)
	owner := f.hosts[0].wallet
	lease := f.lease(t, owner, 10000, f.hosts[1:2])
	f.chain.EconomyVersion = ledger.UpfrontEconomyVersion
	chain, err := ledger.New(f.chain)
	if err != nil {
		t.Fatal(err)
	}
	lease.GenesisID = ""
	lease.EndSlot = f.chain.LeaseEndSlot(0)
	if err := lease.Sign(f.chain, owner); err != nil {
		t.Fatal(err)
	}
	clock := time.Unix(0, 0)
	credit, err := chain.MakeWelcomeBlock(chain.NextWelcomeSlot(), owner.Address())
	if err != nil {
		t.Fatal(err)
	}
	if err := credit.Sign(f.validator); err != nil {
		t.Fatal(err)
	}
	if err := chain.ApplyBlock(credit, clock); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfg := f.cfg
	cfg.Ledger, cfg.LedgerPath, cfg.StatePath = chain, filepath.Join(dir, "ledger.json"), filepath.Join(dir, "coordinator.enc")
	cfg.Now = func() time.Time { return clock }
	engine, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	fee, err := chain.StoragePrice(lease.LogicalBytes)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewStoragePayment(f.chain, owner, fee, 1, lease.ID, lease.Weights())
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Register(lease, tx); err != nil {
		t.Fatal(err)
	}
	tick := func(elapsed time.Duration) Result {
		t.Helper()
		clock = time.Unix(0, 0).Add(elapsed)
		result, err := engine.Tick(context.Background(), clock)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	result := tick(20 * time.Second)
	if result.SettledTransactions != 1 || chain.Balance(owner.Address()) != ledger.WelcomeAmount-fee {
		t.Fatal("did not settle the one-time fee")
	}
	engine, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result = tick(31 * 24 * time.Hour)
	if result.VerifiedBytes == 0 || result.SettledTransactions != 0 || chain.Nonce(owner.Address()) != 1 {
		t.Fatal("monthly boundary expired or rebilled the upfront lease")
	}
	locations, err := engine.RevokeStorage(owner.Address(), lease)
	if err != nil || len(locations) != 1 {
		t.Fatalf("revoke: %v, %d locations", err, len(locations))
	}
	result = tick(31*24*time.Hour + time.Hour)
	if result.VerifiedBytes != 0 || chain.Balance(owner.Address()) != ledger.WelcomeAmount-fee {
		t.Fatal("revoked storage still earned or charged the owner")
	}
}
