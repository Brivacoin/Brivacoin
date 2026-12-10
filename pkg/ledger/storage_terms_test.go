package ledger

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDualTermsPriceReplayAndDomain(t *testing.T) {
	f := newFixture(t)
	legacy := f.cfg
	one := f.cfg
	one.EconomyVersion = UpfrontEconomyVersion
	f.cfg.EconomyVersion = DualEconomyVersion
	if GenesisID(f.cfg) == GenesisID(legacy) || GenesisID(f.cfg) == GenesisID(one) {
		t.Fatal("dual storage did not isolate genesis")
	}
	var err error
	f.ledger, err = New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.fund(t)
	size := uint64(1_000_000_000)
	monthly, _ := f.ledger.StoragePriceForTerm(size, false)
	permanent, _ := f.ledger.StoragePriceForTerm(size, true)
	if monthly != 500_000 || permanent != 5_000_000 {
		t.Fatalf("monthly %d, permanent %d", monthly, permanent)
	}
	original := f.ledger.Balance(f.host.Address())
	hosts := []HostWeight{{Address: f.other.Address(), Bytes: size + 16}}
	tx, err := NewStoragePaymentForTerm(f.cfg, f.host, monthly, 1, strings.Repeat("a", 64), hosts, size, true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(4*SecondsPerSlot, 0)
	bad := f.block(t, 1, []Transaction{tx}, nil)
	if err := f.ledger.ApplyBlock(bad, now); err == nil || !strings.Contains(err.Error(), StoragePriceChanged) {
		t.Fatal("wrong tariff accepted", err)
	}
	tx.StorageTerm = monthlyTerm
	if tx.Verify(f.cfg) == nil {
		t.Fatal("payment signature did not bind term")
	}
	tx.StorageTerm = permanentTerm
	tx.StorageBytes++
	if tx.Verify(f.cfg) == nil {
		t.Fatal("payment signature did not bind bytes")
	}
	if f.ledger.Balance(f.host.Address()) != original {
		t.Fatal("rejected payment changed balance")
	}
	for i, fee := range []Amount{monthly, permanent} {
		n := uint64(i + 1)
		tx, err = NewStoragePaymentForTerm(f.cfg, f.host, fee, n, strings.Repeat([]string{"a", "b"}[i], 64), hosts, size, i == 1)
		if err != nil {
			t.Fatal(err)
		}
		b := f.block(t, n, []Transaction{tx}, nil)
		if err = f.ledger.ApplyBlock(b, now); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(t.TempDir(), "dual-ledger.json")
	if err := f.ledger.Save(file); err != nil {
		t.Fatal(err)
	}
	replay, err := LoadAt(file, f.cfg, now)
	if err != nil || replay.Balance(f.host.Address()) != original-monthly-permanent || replay.Tip() != f.ledger.Tip() {
		t.Fatal("wrong payment history", err)
	}
	for _, cfg := range []Config{legacy, one} {
		old, _ := New(cfg)
		if _, err := old.StoragePriceForTerm(size, !cfg.OneTimeStorage()); err == nil {
			t.Fatal("unexpected terms accepted on previous profile")
		}
		if _, err := LoadAt(file, cfg, now); err == nil {
			t.Fatal("history crossed billing domains")
		}
	}
}
