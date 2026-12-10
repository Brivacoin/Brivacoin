package rewards

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/proof"
)

func fundedDeletionFixture(t *testing.T) (rewardFixture, Lease, ledger.Transaction) {
	t.Helper()
	f := newRewardFixture(t)
	f.bootstrap(t)
	f.tick(t, 0)
	payer := f.hosts[0].wallet
	l := f.lease(t, payer, 10000, f.hosts[1:2])
	l.AutoRepair = true
	if err := l.Sign(f.chain, payer); err != nil {
		t.Fatal(err)
	}
	price, err := f.cfg.Ledger.MonthlyStoragePrice(l.LogicalBytes)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewStoragePayment(f.chain, payer, price, 1, l.ID, l.Weights())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Register(l, tx); err != nil {
		t.Fatal(err)
	}
	return f, l, tx
}

func TestRevocationRejectsForeignClaimAndPersistsAcrossRestart(t *testing.T) {
	f, l, tx := fundedDeletionFixture(t)
	host := l.Assignments[0]
	foreign := f.lease(t, f.hosts[3].wallet, 10000, f.hosts[:1])
	if _, err := f.engine.RevokeStorage(foreign.Owner(), l); err == nil {
		t.Fatal("different authenticated owner accepted")
	}
	if _, err := f.engine.RevokeStorage(foreign.Owner(), foreign); !errors.Is(err, ErrUnknownStorageLease) {
		t.Fatal("unknown contract authorized cleanup", err)
	}
	foreign.ID = l.ID
	if err := foreign.Sign(f.chain, f.hosts[3].wallet); err != nil {
		t.Fatal(err)
	}
	if _, err := f.engine.RevokeStorage(foreign.Owner(), foreign); err == nil {
		t.Fatal("foreign owner took over known lease ID")
	}
	if f.engine.Pending() != 1 {
		t.Fatal("unauthorized claim discarded the pending storage fee")
	}
	locations, err := f.engine.RevokeStorage(l.Owner(), l)
	if err != nil || len(locations) != 1 || !hasLocation(locations, host.PeerID, host.Hash) {
		t.Fatal("incorrect delete plan", err)
	}
	reopened, err := New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	locations, err = reopened.RevokeStorage(l.Owner(), l)
	if err != nil || len(locations) != 1 || reopened.Pending() != 0 {
		t.Fatal("delete retry or pending charge after restart", err)
	}
	if !reopened.AllowPurge(l.Owner(), l.ID, host.Hash, host.PeerID) ||
		reopened.AllowPurge(foreign.Owner(), l.ID, host.Hash, host.PeerID) ||
		reopened.AllowPurge(l.Owner(), l.ID, host.Hash, f.hosts[3].peer) ||
		reopened.AllowPurge(l.Owner(), l.ID, foreign.Assignments[0].Hash, host.PeerID) {
		t.Fatal("cleanup authorization escaped its lease, host or hash")
	}
	if reopened.Register(l, tx) == nil || reopened.RegisterTrustedBootstrap(l) == nil || reopened.Revise(l) == nil {
		t.Fatal("revoked contract reopened")
	}
	if _, found := f.cfg.Ledger.ConfirmedTransaction(tx.ID()); found {
		t.Fatal("pending payment was charged after revocation")
	}
}

func TestRevocationRemembersInterruptedRepairAndExpiredLease(t *testing.T) {
	f, l, tx := fundedDeletionFixture(t)
	f.tick(t, 1)
	if _, ok := f.cfg.Ledger.ConfirmedTransaction(tx.ID()); !ok {
		t.Fatal("missing settled payment")
	}
	dest := l.Assignments[0]
	dest.PeerID, dest.Address = f.hosts[2].peer, f.hosts[2].wallet.Address()
	if _, err := f.engine.BeginRepair(l.ID, dest, ""); err != nil {
		t.Fatal(err)
	}
	// Simulate power loss after the host wrote data but before its read-back.
	cfg := f.cfg
	cfg.Now = func() time.Time { return time.Unix(int64(l.EndSlot+2)*ledger.SecondsPerSlot, 0) }
	reopened, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(reopened.state.Leases) != 0 {
		t.Fatal("expired leases remain active")
	}
	places, err := reopened.RevokeStorage(l.Owner(), l)
	if err != nil || len(places) != 2 || !hasLocation(places, dest.PeerID, dest.Hash) {
		t.Fatal("interrupted repair destination lost on expiry", err)
	}
	if !reopened.AllowPurge(l.Owner(), l.ID, dest.Hash, dest.PeerID) {
		t.Fatal("known incomplete repair could not release its ref")
	}
	if _, ok := f.cfg.Ledger.ConfirmedTransaction(tx.ID()); !ok {
		t.Fatal("deletion erased settled transaction history")
	}
}

type deletionProofGate struct {
	Verifier
	watch string
	entered chan struct{}
	resume chan struct{}
	once sync.Once
}

func (v *deletionProofGate) RequestProof(ctx context.Context, host, hash string, index uint32) (proof.Proof, error) {
	if hash == v.watch {
		v.once.Do(func() { close(v.entered) })
		select {
		case <-v.resume:
		case <-ctx.Done():
			return proof.Proof{}, ctx.Err()
		}
	}
	return v.Verifier.RequestProof(ctx, host, hash, index)
}

func TestRevocationDuringProofDoesNotChargePendingPayment(t *testing.T) {
	f, l, tx := fundedDeletionFixture(t)
	gate := &deletionProofGate{Verifier: f.fake, watch: l.Assignments[0].Hash, entered: make(chan struct{}), resume: make(chan struct{})}
	f.engine.cfg.Verifier = gate
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := f.engine.Tick(ctx, time.Unix(2*ledger.SecondsPerSlot, 0))
		done <- err
	}()
	select {
	case <-gate.entered:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	_, err := f.engine.RevokeStorage(l.Owner(), l)
	close(gate.resume)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, ok := f.cfg.Ledger.ConfirmedTransaction(tx.ID()); ok || f.cfg.Ledger.Nonce(l.Owner()) != 0 {
		t.Fatal("stale proof round charged revoked storage")
	}
}

func TestRevokingSharedCiphertextReleasesOnlyItsLease(t *testing.T) {
	f, l, _ := fundedDeletionFixture(t)
	host := l.Assignments[0]
	other := f.lease(t, f.hosts[2].wallet, l.LogicalBytes, f.hosts[1:2])
	other.Assignments = []Assignment{host}
	if err := other.Sign(f.chain, f.hosts[2].wallet); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.RegisterTrustedBootstrap(other); err != nil {
		t.Fatal(err)
	}
	if _, err := f.engine.RevokeStorage(l.Owner(), l); err != nil {
		t.Fatal(err)
	}
	if !f.engine.AllowPurge(l.Owner(), l.ID, host.Hash, host.PeerID) ||
		f.engine.AllowPurge(l.Owner(), other.ID, host.Hash, host.PeerID) ||
		f.engine.AllowPurge(other.Owner(), other.ID, host.Hash, host.PeerID) {
		t.Fatal("one owner's release affected a different contract")
	}
	if err := f.engine.RegisterTrustedBootstrap(other); err != nil {
		t.Fatal("other owner's live lease disappeared", err)
	}
}
