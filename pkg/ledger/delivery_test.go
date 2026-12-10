package ledger

import (
	"brivacoin.local/ibr/pkg/policy"
	"strings"
	"testing"
	"time"
)

func TestMandatoryDeliveryFeeAndGift(t *testing.T) {
	f := newFixture(t)
	f.fund(t)
	before := f.ledger.Snapshot()
	payer := f.ledger.Balance(f.host.Address())
	fee, _ := policy.ParcelFee(1000)
	gift := AtomsPerIBR / 2
	tx, e := NewPrivateDelivery(f.cfg, f.host, f.other.Address(), strings.Repeat("a", 64), 1000, gift, 1)
	if e != nil {
		t.Fatal(e)
	}
	if _, ok := f.ledger.ConfirmedTransaction(tx.ID()); ok {
		t.Fatal("unconfirmed receipt")
	}
	bad := tx
	bad.Amount = Amount(fee - 1)
	if e = bad.Sign(f.host); e == nil {
		t.Fatal("underpaid transaction accepted")
	}
	bad = tx
	bad.DeliveryBytes++
	if e = bad.Verify(f.cfg); e == nil {
		t.Fatal("mutated fee size accepted")
	}
	b := f.block(t, 1, []Transaction{tx}, nil)
	if e = f.ledger.ApplyBlock(b, time.Unix(2*SecondsPerSlot, 0)); e != nil {
		t.Fatal(e)
	}
	if f.ledger.Balance(f.other.Address()) != gift || f.ledger.Balance(f.host.Address()) != payer-gift-Amount(fee) || f.ledger.Snapshot().Burned != before.Burned+Amount(fee) || f.ledger.Snapshot().Minted != before.Minted {
		t.Fatal("incorrect fee settlement")
	}
	if got, ok := f.ledger.ConfirmedTransaction(tx.ID()); !ok || got.ContractID != tx.ContractID {
		t.Fatal("receipt missing")
	}
	replay := f.block(t, 2, []Transaction{tx}, nil)
	if e = f.ledger.ApplyBlock(replay, time.Unix(3*SecondsPerSlot, 0)); e == nil {
		t.Fatal("replay accepted")
	}
}
