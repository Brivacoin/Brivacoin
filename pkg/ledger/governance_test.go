package ledger

import (
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/policy"
)

func TestConfirmedGovernanceReplaysAndProtectsClosedWindow(t *testing.T) {
	f := newFixture(t)
	f.cfg.ChainID = "ibr-lab-price-governance"
	chain, err := New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	f.ledger = chain
	apply := func(slot uint64, txs []Transaction, hosts []HostWeight) error {
		block := f.block(t, slot, txs, hosts)
		return chain.ApplyBlock(block, time.Unix(int64(slot+1)*f.cfg.SlotSeconds(), 0))
	}
	hosts := []HostWeight{{Address: f.host.Address(), Bytes: 8192}, {Address: f.other.Address(), Bytes: 2048}}
	for _, slot := range []uint64{10, 11, 12} {
		if err := apply(slot, nil, hosts); err != nil {
			t.Fatal(err)
		}
	}
	view := chain.PriceGovernance(f.host.Address())
	if view.Status != "Open" || !view.Eligible || view.EligibleHosts != 2 || view.WindowStartSlot != 12 {
		t.Fatal(view)
	}
	price := Amount(60_000_000)
	first, err := NewPriceVote(f.cfg, f.host, price, view.WindowStartSlot, 1)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewPriceVote(f.cfg, f.other, 40_000_000, view.WindowStartSlot, 1)
	if err != nil {
		t.Fatal(err)
	}
	fake, err := NewPriceVote(f.cfg, f.bystander, price, view.WindowStartSlot, 1)
	if err != nil {
		t.Fatal(err)
	}
	before := chain.Tip()
	if err := apply(13, []Transaction{first, fake}, nil); err == nil || chain.Tip() != before || chain.PriceGovernance(f.host.Address()).Voted {
		t.Fatal("rejected block partially committed a vote")
	}
	if err := apply(13, []Transaction{first, second}, nil); err != nil {
		t.Fatal(err)
	}
	duplicate, err := NewPriceVote(f.cfg, f.host, price, 12, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := apply(14, []Transaction{duplicate}, nil); err == nil {
		t.Fatal("repeat voter accepted")
	}
	if err := apply(15, nil, nil); err != nil {
		t.Fatal(err)
	}
	view = chain.PriceGovernance(f.host.Address())
	if view.CurrentPrice != "0.60000000" || view.Status != "Locked" || view.Result != "Approved" {
		t.Fatal(view)
	}
	fee, err := chain.MonthlyStoragePrice(storageUnitBytes)
	if err != nil || fee != price {
		t.Fatal(fee, err)
	}
	if err := apply(18, []Transaction{duplicate}, nil); err == nil {
		t.Fatal("stale vote crossed into a new window")
	}
	path := filepath.Join(t.TempDir(), "ledger.json")
	if err := chain.Save(path); err != nil {
		t.Fatal(err)
	}
	restored, err := LoadAt(path, f.cfg, time.Unix(200, 0))
	if err != nil {
		t.Fatal(err)
	}
	if got := restored.PriceGovernance(f.host.Address()); got != view {
		t.Fatalf("replay changed result: %+v", got)
	}
}

func TestStorageRateRoundingUsesFullPrecision(t *testing.T) {
	for _, size := range []uint64{0, 1, 2000, 2001, policy.MaxUploadBytes, policy.MaxFileBytes} {
		for _, rate := range []Amount{1, initialStorageRate, maxStorageRate} {
			want := new(big.Int).Mul(new(big.Int).SetUint64(size), new(big.Int).SetUint64(uint64(rate)))
			want.Add(want, new(big.Int).SetUint64(storageUnitBytes-1))
			want.Quo(want, new(big.Int).SetUint64(storageUnitBytes))
			if want.Sign() == 0 {
				want.SetUint64(1)
			}
			got, err := storageQuote(size, rate)
			if err != nil || uint64(got) != want.Uint64() {
				t.Fatal(size, rate, got, want, err)
			}
		}
	}
}

func TestGovernanceSkipsMissedWindowsAndRequiresParticipation(t *testing.T) {
	s := votingSchedule{12, 6, 3, 4, 2, 2}
	p := priceState{
		Window: 12, 
		Weights: map[string]*big.Int{"a":big.NewInt(9), "b":big.NewInt(1)}, 
		Votes: map[string]Amount{"a":60_000_000}, 
	}
	p.advance(s, 17, nil)
	if p.rate() != initialStorageRate || p.Result != "Quorum not reached" {
		t.Fatal(p)
	}
	p.advance(s, 1000000, nil)
	if p.rate() != initialStorageRate || p.Result != "Quorum not reached" || p.LastClosed < 999990 {
		t.Fatal(p)
	}
}

func TestPriceScheduleContinuesAfterLastEmission(t *testing.T) {
	s := schedule(Config{ChainID:"ibr-test"})
	start, open := s.window(155*365*24)
	if !open || start != 155*365*24 || s.duration != 720 {
		t.Fatal(start, open, s)
	}
}
