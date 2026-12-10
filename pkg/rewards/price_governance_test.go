package rewards

import (
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
)

// Registration checks the active price. A retry of an already admitted signed
// contract must survive a vote, even before the first proof has settled its fee.
func TestPriceChangeHonoursAdmittedLeaseAndRejectsNewStalePayment(t *testing.T) {
	f := newRewardFixture(t)
	f.chain.ChainID = "ibr-lab-storage-price-test"
	chain, err := ledger.New(f.chain)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.Ledger = chain
	f.engine, err = New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	owner, a, b := f.hosts[0].wallet, f.hosts[1].wallet, f.hosts[2].wallet
	hosts := []ledger.HostWeight{{Address: owner.Address(), Bytes: 2048}, {Address: a.Address(), Bytes: 8192}, {Address: b.Address(), Bytes: 8192}}
	apply := func(slot uint64, txs []ledger.Transaction) {
		t.Helper()
		block, err := chain.MakeBlock(slot, txs, hosts)
		if err != nil {
			t.Fatal(err)
		}
		if err := block.Sign(f.validator); err != nil {
			t.Fatal(err)
		}
		if err := chain.ApplyBlock(block, time.Unix(int64(slot+1)*f.chain.SlotSeconds(), 0)); err != nil {
			t.Fatal(err)
		}
	}
	apply(10, nil)
	apply(11, nil)
	apply(12, nil)

	l := f.lease(t, owner, 100_000, f.hosts[1:3])
	price, err := chain.MonthlyStoragePrice(l.LogicalBytes)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewStoragePayment(f.chain, owner, price, 1, l.ID, l.Weights())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Register(l, tx); err != nil {
		t.Fatal(err)
	}
	first, err := ledger.NewPriceVote(f.chain, a, 60_000_000, 12, 1)
	if err != nil {
		t.Fatal(err)
	}
	second, err := ledger.NewPriceVote(f.chain, b, 60_000_000, 12, 1)
	if err != nil {
		t.Fatal(err)
	}
	apply(13, []ledger.Transaction{first, second})
	apply(15, nil)
	if err := f.engine.Register(l, tx); err != nil {
		t.Fatal("previously accepted contract was repriced", err)
	}
	different := f.lease(t, owner, 100_000, f.hosts[1:3])
	stale, err := ledger.NewStoragePayment(f.chain, owner, price, 1, different.ID, different.Weights())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Register(different, stale); err == nil || err.Error() != ledger.StoragePriceChanged {
		t.Fatal("new contract did not request a new quote", err)
	}
}
