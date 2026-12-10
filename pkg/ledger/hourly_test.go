package ledger

import (
	"brivacoin.local/ibr/pkg/policy"
	"path/filepath"
	"testing"
	"time"
)

func TestHourlySharesConfirmedOnlyOnce(t *testing.T) {
	f := newFixture(t)
	f.cfg.ChainID = policy.PublicBetaPrefix + "hourly-test"
	f.cfg.EconomyVersion = DualEconomyVersion
	old := f.cfg
	f.cfg.EconomyVersion = policy.HourlyDualVersion
	var err error
	f.ledger, err = New(f.cfg)
	if err != nil || GenesisID(old) == GenesisID(f.cfg) || !f.cfg.StorageChoice() || f.ledger.Snapshot().Minted != 0 {
		t.Fatal("fresh hourly genesis", err)
	}
	a, b := f.host.Address(), f.other.Address()
	now := time.Unix(14400, 0)
	apply := func(slot uint64, addr string) {
		t.Helper()
		block := f.block(t, slot, nil, []HostWeight{{addr, 100}})
		if err := f.ledger.ApplyBlock(block, now); err != nil {
			t.Fatal(slot, err)
		}
	}
	for i := uint64(0); i < 359; i++ {
		apply(i, a)
	}
	if f.ledger.Balance(a) != 0 || f.ledger.Snapshot().Minted != 0 {
		t.Fatal("early credit")
	}
	tx, err := NewTransfer(f.cfg, f.host, b, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.ledger.ApplyBlock(f.block(t, 359, []Transaction{tx}, nil), now); err == nil {
		t.Fatal("spent unissued shares")
	}
	path := filepath.Join(t.TempDir(), "ledger.json")
	if err = f.ledger.Save(path); err != nil {
		t.Fatal(err)
	}
	f.ledger, err = LoadAt(path, f.cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	apply(359, b)
	if f.ledger.Balance(a) != HourlyEmission(0)-f.cfg.HourlyEmission(359) || f.ledger.Balance(b) != f.cfg.HourlyEmission(359) || f.ledger.Snapshot().Minted != HourlyEmission(0) {
		t.Fatal("distribution mismatch")
	}
	apply(360, b)
	apply(720, a)
	if f.ledger.Balance(b) != f.cfg.HourlyEmission(359)+f.cfg.HourlyEmission(360) {
		t.Fatal("missed close or extra credit")
	}
	apply(721, a)
	if f.ledger.Snapshot().Minted != HourlyEmission(0)+f.cfg.HourlyEmission(360) {
		t.Fatal("duplicate credit")
	}
	if err = f.ledger.Save(path); err != nil {
		t.Fatal(err)
	}
	got, err := LoadAt(path, f.cfg, now)
	if err != nil || got.Balance(a) != f.ledger.Balance(a) || got.Snapshot().Accounts[a].Accrued != f.ledger.Snapshot().Accounts[a].Accrued {
		t.Fatal("replay", err)
	}
}
