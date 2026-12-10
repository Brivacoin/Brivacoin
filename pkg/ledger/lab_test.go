package ledger

import (
	"brivacoin.local/ibr/pkg/policy"
	"path/filepath"
	"testing"
	"time"
)

func TestIsolatedLabGrantTransferAndReplay(t *testing.T) {
	f := newFixture(t)
	normal := f.cfg
	f.cfg.ChainID = "ibr-lab-unit"
	l, err := New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.ledger = l
	if f.cfg.SlotSeconds() != 10 || normal.SlotSeconds() != 3600 || GenesisID(normal) == GenesisID(f.cfg) {
		t.Fatal("timing/genesis isolation failed")
	}
	path := filepath.Join(t.TempDir(), "ledger.json")
	now := time.Unix(0, 0)
	grant := func(address string) Block {
		b, e := l.MakeWelcomeBlock(0, address)
		if e != nil {
			t.Fatal(e)
		}
		if e = b.Sign(f.validator); e != nil {
			t.Fatal(e)
		}
		return b
	}
	a := grant(f.host.Address())
	if err = l.ApplyBlockAndSave(a, now, path); err != nil {
		t.Fatal(err)
	}
	if l.Balance(f.host.Address()) != 10*AtomsPerIBR || l.HasVerifiedContribution(f.host.Address()) || l.Balance(f.bystander.Address()) != 0 {
		t.Fatal("grant confused with proof rewards")
	}
	if err = l.ApplyBlock(grant(f.host.Address()), now); err == nil {
		t.Fatal("duplicate grant accepted")
	}
	if err = l.ApplyBlockAndSave(grant(f.other.Address()), now, path); err != nil {
		t.Fatal(err)
	}
	tx, err := NewTransfer(f.cfg, f.host, f.other.Address(), AtomsPerIBR, 1)
	if err != nil {
		t.Fatal(err)
	}
	if tx.Verify(normal) == nil {
		t.Fatal("lab transaction valid on normal genesis")
	}
	b := f.block(t, 0, []Transaction{tx}, nil)
	if err = l.ApplyBlock(b, time.Unix(9, 0)); err == nil {
		t.Fatal("premature block")
	}
	if err = l.ApplyBlockAndSave(b, time.Unix(10, 0), path); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadAt(path, f.cfg, time.Unix(10, 0))
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Balance(f.host.Address()) != 9*AtomsPerIBR || loaded.Balance(f.other.Address()) != 11*AtomsPerIBR || loaded.Snapshot().Minted != 20*AtomsPerIBR || !loaded.WelcomeClaimed(f.host.Address()) {
		t.Fatal("wrong replayed lab balances")
	}
	if _, err = LoadAt(path, normal, time.Unix(10, 0)); err == nil {
		t.Fatal("lab history loaded under normal rules")
	}
}

func TestLabFaucetTotalCap(t *testing.T) {
	f := newFixture(t)
	f.cfg.ChainID = "ibr-lab-cap"
	l, err := New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Begin immediately before the last grant. A balance and a lifetime issuance
	// already exist for the grants preceding this boundary.
	prior := Amount(policy.LabBudget - policy.LabGrant)
	l.state.Minted, l.state.Circulating, l.state.WelcomeIssued = prior, prior, prior
	l.state.Accounts[f.host.Address()] = Account{Balance: prior, Welcomed: true}
	for i := 0; i <= 1; i++ {
		w := testWallet(t)
		b, e := l.MakeWelcomeBlock(0, w.Address())
		if e != nil {
			t.Fatal(e)
		}
		if e = b.Sign(f.validator); e != nil {
			t.Fatal(e)
		}
		e = l.ApplyBlock(b, time.Unix(0, 0))
		if (i == 0 && e != nil) || (i == 1 && e == nil) {
			t.Fatalf("unexpected faucet cap result at %d: %v", i, e)
		}
	}
	if l.Snapshot().WelcomeIssued != Amount(policy.LabBudget) || l.Snapshot().Minted != Amount(policy.LabBudget) {
		t.Fatal("incorrect lab mint total")
	}
}

func TestFastCycleGenesisIsOptIn(t *testing.T) {
	standard := newFixture(t).cfg
	standard.ChainID = policy.LabPrefix + "default"
	cycle := standard
	cycle.ChainID = policy.LabCyclePrefix + "quick"
	if standard.SlotSeconds() != 10 || cycle.SlotSeconds() != 10 || GenesisID(standard) == GenesisID(cycle) {
		t.Fatal("experimental calendars must have isolated genesis IDs")
	}
	if cycle.TerminalSlots() != 180 || standard.TerminalSlots() != TerminalRewardSlots {
		t.Fatal("short emission schedule leaked to ordinary experimental network")
	}
	if cycle.HourlyEmission(cycle.TerminalSlots()) != 0 || standard.HourlyEmission(180) != HourlyEmission(180) || standard.HourlyEmission(180) == 0 {
		t.Fatal("the short economic schedule expired the regular test faucet network")
	}
}

func TestPublicBetaPreservesRealHourlyIssuance(t *testing.T) {
	cfg := newFixture(t).cfg
	cfg.ChainID = policy.PublicBetaPrefix + "calendar"
	const perHour = policy.PublicBetaSlotsPerHour
	if cfg.TerminalSlots() != TerminalRewardSlots*perHour || cfg.SlotSeconds() != 10 {
		t.Fatal("unexpected public test settlement calendar")
	}
	for hour := uint64(0); hour <= TerminalRewardSlots; hour += SlotsPerEpoch {
		for _, h := range []uint64{hour, hour + 1} {
			var sum Amount
			for slot := h*perHour; slot < (h+1)*perHour; slot++ {
				sum += cfg.HourlyEmission(slot)
			}
			if sum != HourlyEmission(h) {
				t.Fatalf("hour %d: total %d, want %d", h, sum, HourlyEmission(h))
			}
		}
	}
	if cfg.HourlyEmission(cfg.TerminalSlots()-1) == 0 || cfg.HourlyEmission(cfg.TerminalSlots()) != 0 {
		t.Fatal("incorrect public test emission boundary")
	}
}
