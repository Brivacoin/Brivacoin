package ledger

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfirmationIndexCommitAndReplay(t *testing.T) {
	f := newFixture(t)
	f.fund(t)
	now := time.Unix(10*SecondsPerSlot, 0)
	contract := strings.Repeat("a", 64)
	parcel := strings.Repeat("b", 64)
	payer, recipient := f.host.Address(), f.other.Address()
	receipt, err := NewPrivateDelivery(f.cfg, f.host, recipient, parcel, 1000, AtomsPerIBR/2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.ledger.ApplyBlock(f.block(t, 1, []Transaction{receipt}, nil), now); err != nil {
		t.Fatal(err)
	}
	if !f.ledger.HasConfirmedContract(parcel) || f.ledger.StoragePaid(parcel) || f.ledger.StoragePaidBy(parcel, payer) || f.ledger.StoragePaidBy(parcel, "") {
		t.Fatal("a delivery commitment must never fund storage")
	}
	hosts := []HostWeight{{f.bystander.Address(), 1}}
	payment, err := NewStoragePayment(f.cfg, f.host, 100, 2, contract, hosts)
	if err != nil {
		t.Fatal(err)
	}
	candidate := f.block(t, 2, []Transaction{payment}, nil)
	checkAbsent := func() {
		t.Helper()
		if _, ok := f.ledger.ConfirmedTransaction(payment.ID()); ok || f.ledger.HasConfirmedContract(contract) || f.ledger.StoragePaid(contract) || f.ledger.StoragePaidBy(contract, payer) {
			t.Fatal("uncommitted transaction became visible")
		}
	}
	checkAbsent()
	invalid := cloneBlock(candidate)
	invalid.Signature[0] ^= 1
	if f.ledger.ApplyBlock(invalid, now) == nil {
		t.Fatal("invalid block accepted")
	}
	checkAbsent()
	dir := t.TempDir()
	if f.ledger.ApplyBlockAndSave(candidate, now, dir) == nil {
		t.Fatal("expected write to directory to fail")
	}
	checkAbsent()
	path := filepath.Join(dir, "ledger.json")
	if err := f.ledger.ApplyBlockAndSave(candidate, now, path); err != nil {
		t.Fatal(err)
	}
	candidate.Transactions[0].Hosts[0].Bytes++
	candidate.Transactions[0].Signature[0] ^= 1
	if !f.ledger.StoragePaidBy(contract, payer) || f.ledger.StoragePaidBy(contract, recipient) {
		t.Fatal("wrong storage payer")
	}
	// A second payer can reuse a commitment in replayed ledger data.
	// Match the complete-history predicate independently for each owner.
	second, err := NewStoragePayment(f.cfg, f.other, 100, 1, contract, hosts)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.ApplyBlockAndSave(f.block(t, 3, []Transaction{second}, nil), now, path); err != nil {
		t.Fatal(err)
	}
	replayed, err := LoadAt(path, f.cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []*Ledger{f.ledger, replayed} {
		if !l.StoragePaid(contract) || !l.HasConfirmedContract(contract) || !l.StoragePaidBy(contract, payer) || !l.StoragePaidBy(contract, recipient) || l.StoragePaidBy(contract, f.bystander.Address()) || l.StoragePaid(parcel) || !l.HasConfirmedContract(parcel) {
			t.Fatal("storage or delivery index disagrees with accepted blocks")
		}
		for _, tx := range []Transaction{receipt, payment, second} {
			got, ok := l.ConfirmedTransaction(tx.ID())
			if !ok || got.ID() != tx.ID() {
				t.Fatal("wrong confirmed lookup")
			}
			got.PublicKey[0] ^= 1
			got.Signature[0] ^= 1
			if len(got.Hosts) > 0 {
				got.Hosts[0].Bytes++
			}
			if again, ok := l.ConfirmedTransaction(tx.ID()); !ok || again.ID() != tx.ID() {
				t.Fatal("caller mutated ledger data")
			}
		}
	}
}
