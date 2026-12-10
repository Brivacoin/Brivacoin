package chainnet

import (
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/rewards"
	"context"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// A reservation must survive a validator restart without consuming the next
// nonce. A normal transfer confirms first, then the exact fee on fresh proof.
func TestUploadReservationPrecedesFeeAndYieldsNonce(t *testing.T) {
	v := &heldStorageProof{data: []byte("synthetic ciphertext and authentication tag")}
	v.calls.Store(1)
	s, seats, hosts, certify := newCapacityWitness(t, v)
	cfg, now := s.Ledger.Config(), s.committeeClock()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	slot, _ := rewards.LatestCompletedSlot(cfg, now)
	owner := hosts[0]
	a := rewards.Assignment{Hash: fmt.Sprintf("%x", sha256.Sum256(v.data)), Root: proof.MerkleRoot(v.data), Size: uint32(len(v.data)), PeerID: rpcNode(t, hosts[1], nil).ID(), Address: hosts[1].Address()}
	l := rewards.Lease{LogicalBytes: uint64(len(v.data) - 16), StartSlot: slot - 1, EndSlot: cfg.LeaseEndForTerm(slot-1, false), Assignments: []rewards.Assignment{a}}
	check(l.Sign(cfg, owner))
	fee, err := s.Ledger.StoragePriceForTerm(l.LogicalBytes, false)
	check(err)
	grant := rewards.SignUploadReservation(owner, l.ID, fee, now)
	ec := rewards.Config{Ledger: s.Ledger, Signer: seats[2], Verifier: v, Now: func() time.Time { return now }, StatePath: filepath.Join(t.TempDir(), "validator.enc")}
	e, err := rewards.New(ec)
	check(err)
	for _, invalid := range []rewards.UploadReservation{
		rewards.SignUploadReservation(hosts[1], l.ID, fee, now),
		rewards.SignUploadReservation(owner, l.ID, fee, now.Add(-time.Hour)),
		rewards.SignUploadReservation(owner, l.ID, fee, now.Add(time.Hour)),
		rewards.SignUploadReservation(owner, l.ID, fee+1, now),
		rewards.SignUploadReservation(owner, a.Hash, fee, now),
	} {
		if e.ReserveUpload(l, invalid) == nil {
			t.Fatal("invalid staging permission accepted")
		}
	}
	check(e.ReserveUpload(l, grant))
	check(e.ReserveUpload(l, grant))
	e, err = rewards.New(ec)
	check(err)
	s.Engine = e
	check(e.AuthorizeUpload(owner.Address(), a.PeerID, l.ID, a.Hash, a.Size))
	if e.AuthorizeUpload(owner.Address(), a.PeerID, l.ID, a.Hash, a.Size+1) == nil || e.AuthorizeUpload(owner.Address(), s.Node.ID(), l.ID, a.Hash, a.Size) == nil {
		t.Fatal("admitted uncommitted shard")
	}
	if e.UploadReady(l.ID) || e.Pending() != 0 || s.Ledger.Nonce(owner.Address()) != 0 {
		t.Fatal("reserved nonce or counted unverified data")
	}
	now = now.Add(31 * time.Minute)
	if e.AuthorizeUpload(owner.Address(), a.PeerID, l.ID, a.Hash, a.Size) == nil {
		t.Fatal("permission did not expire")
	}
	now = s.committeeClock()
	check(e.ReserveUpload(l, grant))
	overspend, err := ledger.NewTransfer(cfg, owner, a.Address, ledger.WelcomeAmount, 1)
	check(err)
	if e.AllowsUserPayment(overspend) {
		t.Fatal("spent upload reservation")
	}
	transfer, err := ledger.NewTransfer(cfg, owner, a.Address, 100, 1)
	check(err)
	if !e.AllowsUserPayment(transfer) {
		t.Fatal("blocked P1 payment while upload held no nonce")
	}
	b, err := s.Ledger.MakeBlock(slot-1, []ledger.Transaction{transfer}, nil)
	check(err)
	check(s.verifyCommitteeProposal(t.Context(), committeeProposal{Block: b}))
	certify(b)
	check(e.AuthorizeUpload(owner.Address(), a.PeerID, l.ID, a.Hash, a.Size))
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() { defer close(stopped); e.RunCapacityProofs(ctx) }()
	defer func() { cancel(); <-stopped }()
	until := time.Now().Add(5 * time.Second)
	for !e.UploadReady(l.ID) {
		if time.Now().After(until) {
			t.Fatal("missing independent pre-payment proof")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if txs, weights := e.ReadyCapacity(slot); len(txs) != 0 || len(weights) != 0 {
		t.Fatal("unsigned reservation created a payout")
	}
	tx, err := ledger.NewStoragePaymentForTerm(cfg, owner, fee, 2, l.ID, l.Weights(), l.LogicalBytes, false)
	check(err)
	check(e.Register(l, tx))
	check(e.Register(l, tx))
	if e.ReserveUpload(l, grant) == nil {
		t.Fatal("downgraded signed fee to reservation")
	}
	txs, _ := e.ReadyCapacity(slot)
	if len(txs) != 1 || txs[0].ID() != tx.ID() || e.Pending() != 1 {
		t.Fatal("missing or duplicated final fee")
	}
	b, err = s.Ledger.MakeBlock(slot, txs, []ledger.HostWeight{{Address: a.Address, Bytes: 5_000_000_000}})
	check(err)
	certify(b)
	if s.Ledger.Nonce(owner.Address()) != 2 || !s.Ledger.StoragePaidBy(l.ID, owner.Address()) || s.Ledger.Balance(owner.Address()) != ledger.WelcomeAmount-100-fee {
		t.Fatal("incorrect settlement after interleaving")
	}
	if e.ReserveUpload(l, grant) == nil {
		t.Fatal("confirmed lease accepted a second fee")
	}
}
