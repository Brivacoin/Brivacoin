package chainnet

import (
	"context"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

func TestSingleOnlineStartThenCommitteeWithoutStarter(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	seats := []*wallet.Wallet{freshWallet(t), freshWallet(t), freshWallet(t)}
	sort.Slice(seats, func(i, j int) bool { return seats[i].Address() < seats[j].Address() })
	start := time.Now().Truncate(time.Hour).Add(-2 * time.Hour)
	cfg := ledger.Config{EconomyVersion: ledger.DualEconomyVersion, ChainID: policy.PublicBetaPrefix + "start", GenesisTime: start.Unix(), TestStarter: seats[2].Address()}
	for _, seat := range seats {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, seat.Address())
	}
	open := func(i int) *Service {
		t.Helper()
		d := t.TempDir()
		w := freshWallet(t)
		l, err := ledger.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(rpcNode(t, w, nil), w, l, nil, filepath.Join(d, "ledger.json"))
		if err != nil {
			t.Fatal(err)
		}
		v, err := ledger.OpenVoter(d, l, seats[i])
		if err != nil {
			t.Fatal(err)
		}
		if err = s.EnableCommittee(v, seats[i]); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	join := func(a, b *Service) {
		t.Helper()
		if err := a.Node.Connect(ctx, b.Node.Addresses()[0]); err != nil {
			t.Fatal(err)
		}
		if _, err := a.SyncAvailable(ctx, ""); err != nil {
			t.Fatal(err)
		}
	}
	online := func(context.Context) bool { return true }
	offline := func(context.Context) bool { return false }
	reserved := func() int64 { return 5_000_000_000 }
	a := open(2)
	clock := start.Add(time.Minute)
	a.committeeClock = func() time.Time { return clock }
	if a.AdvanceTestStart(ctx, offline, reserved) == nil || a.Ledger.Height() != 0 {
		t.Fatal("first wallet was funded while offline")
	}
	if a.RequestWelcome(ctx, "") == nil || a.Ledger.Height() != 0 {
		t.Fatal("ordinary activation path skipped readiness")
	}
	if a.AdvanceTestStart(ctx, online, func() int64 { return 4_000_000_000 }) == nil {
		t.Fatal("undersized host accepted")
	}
	if err := a.AdvanceTestStart(ctx, online, reserved); err != nil {
		t.Fatal(err)
	}
	if a.Ledger.Balance(a.wallet.Address()) != ledger.AtomsPerIBR || a.Ledger.Totals().WelcomeIssued != ledger.WelcomeAmount {
		t.Fatal("first bonus malformed")
	}
	if err := a.AdvanceTestStart(ctx, online, reserved); err != nil {
		t.Fatal(err)
	}
	if a.Ledger.Height() != 2 || a.Ledger.Balance(a.wallet.Address()) != ledger.WelcomeAmount+cfg.HourlyEmission(5) {
		t.Fatal("initial capacity never rewarded")
	}
	if err := a.AdvanceTestStart(ctx, online, reserved); err != nil || a.Ledger.Height() != 2 {
		t.Fatal("duplicate same-slot credit", err)
	}
	clock = clock.Add(time.Minute)
	if a.AdvanceTestStart(ctx, offline, reserved) == nil || a.Ledger.Height() != 2 {
		t.Fatal("offline slot minted")
	}
	if err := a.AdvanceTestStart(ctx, online, reserved); err != nil || a.Ledger.Height() != 3 {
		t.Fatal("resumption", err)
	}
	if a.Ledger.Totals().Minted != ledger.WelcomeAmount+cfg.HourlyEmission(5)+cfg.HourlyEmission(11) {
		t.Fatal("offline time backfilled")
	}
	fork, err := ledger.Load(a.LedgerPath, cfg)
	if err != nil || fork.Tip() != a.Ledger.Tip() || !fork.StarterOpen() {
		t.Fatal("first-wallet restart", err)
	}
	b, c := open(0), open(1)
	if b.AdvanceTestStart(ctx, online, reserved) == nil {
		t.Fatal("second signer issued a competing root")
	}
	join(b, c)
	if err := b.RequestWelcome(ctx, ""); err == nil || b.Ledger.Height() != 0 || c.Ledger.Height() != 0 {
		t.Fatal("other seats forked the initial wallet")
	}
	join(b, a)
	if err := b.RequestWelcome(ctx, ""); err != nil {
		t.Fatal("joint activation", err)
	}
	if b.Ledger.StarterOpen() || a.Ledger.StarterOpen() {
		t.Fatal("second activation didn't close bootstrap")
	}
	if a.AdvanceTestStart(ctx, online, reserved) == nil {
		t.Fatal("starter still active")
	}
	second, ok := b.Ledger.BlockAt(4)
	if !ok || len(second.Certificate) < 2 {
		t.Fatal("second welcome missing joint certificate")
	}
	for _, approval := range second.Certificate {
		reduced := second
		reduced.Certificate = []ledger.Attestation{approval}
		if err := fork.ApplyBlock(reduced, time.Now()); err == nil {
			t.Fatal("second wallet was activated unilaterally")
		}
	}
	if err := fork.ApplyBlock(second, time.Now()); err != nil {
		t.Fatal(err)
	}
	restored, err := ledger.Load(a.LedgerPath, cfg)
	if err != nil || restored.StarterOpen() {
		t.Fatal("restart reverted committee transition", err)
	}
	a.Close()
	_ = a.Node.Close()
	if _, err := c.SyncAvailable(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if err := c.RequestWelcome(ctx, ""); err != nil {
		t.Fatal("starter offline", err)
	}
	tx, err := ledger.NewTransfer(cfg, c.wallet, b.wallet.Address(), ledger.AtomsPerIBR/4, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.Submit(ctx, "", tx); err != nil {
		t.Fatal("payment after handover", err)
	}
	if b.Ledger.Tip() != c.Ledger.Tip() || b.Ledger.Balance(b.wallet.Address()) != ledger.AtomsPerIBR*5/4 {
		t.Fatal("surviving pair disagrees")
	}
}
