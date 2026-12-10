package ledger

import (
	"path/filepath"
	"testing"
	"time"
)

func TestUpfrontEconomyChargesOnceAndReplaysHourlyIssuance(t *testing.T) {
	f := newFixture(t)
	previous := f.cfg
	f.cfg.EconomyVersion = UpfrontEconomyVersion
	if GenesisID(f.cfg) == GenesisID(previous) {
		t.Fatal("changed economy has same genesis")
	}
	var err error
	f.ledger, err = New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rate := f.ledger.StorageUnitRate(); rate != 5*AtomsPerIBR {
		t.Fatalf("upfront rate = %d", rate)
	}
	quote, err := f.ledger.StoragePrice(1_000_000_000)
	if err != nil || quote != 5_000_000 {
		t.Fatalf("upfront quote = %d, %v", quote, err)
	}
	hosts := []HostWeight{{Address: f.host.Address(), Bytes: 4096}}
	apply := func(slot uint64, weights []HostWeight, expected Amount) {
		t.Helper()
		block := f.block(t, slot, nil, weights)
		now := time.Unix(f.cfg.GenesisTime+int64(slot+1)*f.cfg.SlotSeconds(), 0)
		if err := f.ledger.ApplyBlock(block, now); err != nil {
			t.Fatal(err)
		}
		if got := f.ledger.Snapshot().Minted; got != expected {
			t.Fatalf("slot %d issued a cumulative %d, want %d", slot, got, expected)
		}
	}
	apply(0, hosts, 0)
	apply(358, hosts, 0)
	apply(359, nil, 0)
	apply(360, hosts, HourlyEmission(0))
	apply(361, hosts, HourlyEmission(0))
	apply(719, hosts, HourlyEmission(0)+HourlyEmission(1))
	apply(1439, hosts, HourlyEmission(0)+HourlyEmission(1)+HourlyEmission(3))
	path := filepath.Join(t.TempDir(), "ledger.json")
	if err := f.ledger.Save(path); err != nil {
		t.Fatal(err)
	}
	replica, err := LoadAt(path, f.cfg, time.Unix(24*3600, 0))
	if err != nil {
		t.Fatal(err)
	}
	got, want := replica.Snapshot(), f.ledger.Snapshot()
	if got.Tip != want.Tip || got.Minted != want.Minted || got.LastPaidHour != 4 || got.RewardedSlots != 3 {
		t.Fatal("hourly proof history changed during replay")
	}
	if _, err := LoadAt(path, previous, time.Unix(24*3600, 0)); err == nil {
		t.Fatal("upfront history loaded under legacy rules")
	}
}
