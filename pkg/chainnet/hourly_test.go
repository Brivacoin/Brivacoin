package chainnet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/storage"
	"brivacoin.local/ibr/pkg/wallet"
)

// Two of three committee seats are online. One also stores the same number
// of bytes as an ordinary host. Neither signing nor reserving space earns.
func TestHourlyCommitteeEqualStorageAndClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	seats := []*wallet.Wallet{freshWallet(t), freshWallet(t), freshWallet(t)}
	sort.Slice(seats, func(i, j int) bool { return seats[i].Address() < seats[j].Address() })
	cfg := ledger.Config{ChainID: policy.PublicBetaPrefix + "hourly-equal", GenesisTime: time.Now().Truncate(time.Hour).Add(-3 * time.Hour).Unix(), EconomyVersion: policy.HourlyDualVersion}
	for _, w := range seats {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	var clock atomic.Int64
	advance := func(slot int64) { clock.Store(cfg.GenesisTime + slot*cfg.SlotSeconds()) }
	advance(358)
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	var nodes []*Service
	for i := 0; i < 4; i++ {
		w := freshWallet(t)
		path := t.TempDir()
		var vault *storage.Vault
		var err error
		if i == 1 || i == 3 {
			vault, err = storage.Create(filepath.Join(path, "data"), storage.MinCapacity)
			if err != nil {
				t.Fatal(err)
			}
			defer vault.Close()
		}
		id, err := w.DeriveKey("p2p-test", nil)
		if err != nil {
			t.Fatal(err)
		}
		n, err := p2p.New(ctx, p2p.Config{Network: "hourly-equal", AllowPrivate: true, Listen: []string{"/ip4/127.0.0.1/tcp/0"}, Identity: id[:], Vault: vault})
		if err != nil {
			t.Fatal(err)
		}
		defer n.Close()
		l, err := ledger.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var engine *rewards.Engine
		if i < 2 {
			engine, err = rewards.New(rewards.Config{Ledger: l, Signer: seats[i], Verifier: n, Now: now, StatePath: filepath.Join(path, "leases")})
			if err != nil {
				t.Fatal(err)
			}
		}
		s, err := New(n, w, l, engine, filepath.Join(path, "ledger.json"))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		s.committeeClock = now
		if i < 2 {
			v, err := ledger.OpenVoter(path, l, seats[i])
			if err != nil {
				t.Fatal(err)
			}
			if err = s.EnableCommittee(v, seats[i]); err != nil {
				t.Fatal(err)
			}
		}
		s.EnableAutomaticUploads("")
		if s.SharedCapacityEnabled() || !s.UploadReservationsEnabled() {
			t.Fatal("wrong capacity policy")
		}
		for _, prev := range nodes {
			if err := n.Connect(ctx, prev.Node.Addresses()[0]); err != nil {
				t.Fatal(err)
			}
		}
		nodes = append(nodes, s)
	}
	owner, leader := nodes[2], nodes[0]
	hosts := []*Service{nodes[1], nodes[3]}
	if err := owner.RequestWelcome(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if owner.Ledger.Balance(owner.wallet.Address()) != cfg.WelcomeGrant() {
		t.Fatal("missing welcome")
	}
	raw := bytes.Repeat([]byte("ciphertext"), 32)
	lease := rewards.Lease{LogicalBytes: uint64(len(raw) - 16), StartSlot: 357, EndSlot: cfg.LeaseEndForTerm(357, false)}
	for _, h := range hosts {
		lease.Assignments = append(lease.Assignments, rewards.Assignment{PeerID: h.Node.ID(), Address: h.wallet.Address(), Hash: fmt.Sprintf("%x", sha256.Sum256(raw)), Root: proof.MerkleRoot(raw), Size: uint32(len(raw))})
	}
	if err := lease.Sign(cfg, owner.wallet); err != nil {
		t.Fatal(err)
	}
	price, err := owner.Ledger.StoragePriceForTerm(lease.LogicalBytes, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.ReserveUpload(ctx, lease, price); err != nil {
		t.Fatal("reserve", err)
	}
	for _, h := range hosts {
		if _, err := owner.Node.PutForLease(ctx, h.Node.ID(), raw, lease.ID); err != nil {
			t.Fatal("store", err)
		}
	}
	wait := func(what string, cond func() bool) {
		t.Helper()
		until := time.Now().Add(8 * time.Second)
		for !cond() {
			if time.Now().After(until) {
				t.Fatal(what)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	wait("no staging proofs", func() bool { return owner.CheckUploadProofs(ctx, lease.ID) == nil })
	if err := leader.SettleCommitteeStorage(ctx); err != nil || leader.Ledger.Height() != 1 {
		t.Fatal("rewarded unpaid or empty capacity", err)
	}
	tx, err := ledger.NewStoragePaymentForTerm(cfg, owner.wallet, price, 1, lease.ID, lease.Weights(), lease.LogicalBytes, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Register(ctx, "", lease, tx); err != nil {
		t.Fatal(err)
	}
	settle := func() {
		t.Helper()
		if err := leader.SettleCommitteeStorage(ctx); err != nil {
			t.Fatal("settlement", err)
		}
	}
	settle()
	if !leader.Ledger.StoragePaid(lease.ID) || leader.Ledger.Snapshot().RewardedSlots != 0 {
		t.Fatal("fee settlement")
	}
	proofs := func(slot uint64) {
		t.Helper()
		wait("missing paid proofs", func() bool {
			for _, s := range nodes[:2] {
				_, weights := s.Engine.ReadyCapacity(slot)
				if len(weights) != 2 || weights[0].Bytes != uint64(len(raw)) || weights[1].Bytes != uint64(len(raw)) {
					return false
				}
				if _, future := s.Engine.ReadyCapacity(slot + 1); len(future) != 0 {
					t.Fatal("reused proof")
				}
			}
			return true
		})
	}
	proofs(358)
	advance(359)
	settle()
	state := leader.Ledger.Snapshot()
	a, b := hosts[0].wallet.Address(), hosts[1].wallet.Address()
	shareA, shareB := state.Accounts[a].Accrued, state.Accounts[b].Accrued
	if shareA == 0 || shareA > shareB+1 || shareB > shareA+1 || shareA+shareB != cfg.HourlyEmission(358) || state.Minted != cfg.WelcomeGrant() {
		t.Fatal("unequal or premature reward", state)
	}
	proofs(359)
	advance(360)
	if _, err := owner.Sync(ctx, ""); err != nil {
		t.Fatal(err)
	}
	send, err := ledger.NewTransfer(cfg, owner.wallet, leader.wallet.Address(), 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Submit(ctx, "", send); err != nil {
		t.Fatal("payment", err)
	}
	if !leader.Ledger.RewardDue(359) || leader.Ledger.HourlyCloseDue(359) || leader.Ledger.Snapshot().Minted != cfg.WelcomeGrant() {
		t.Fatal("transfer closed reward round")
	}
	settle()
	expect := cfg.WelcomeGrant() + cfg.HourlyEmission(358) + cfg.HourlyEmission(359)
	if leader.Ledger.Snapshot().Minted != expect || leader.Ledger.RewardDue(359) {
		t.Fatal("missing final proof")
	}
	proofs(360)
	advance(361)
	settle()
	if leader.Ledger.Snapshot().Minted != expect || !leader.Ledger.HourlyCloseDue(720) {
		t.Fatal("early payout or missed close")
	}
	// All subsequent rounds were missed. The committee can still close the
	// elapsed hour without a fresh proof, but cannot issue for the gap.
	advance(721)
	settle()
	expect += cfg.HourlyEmission(360)
	if leader.Ledger.Snapshot().Minted != expect || leader.Ledger.HourlyCloseDue(720) {
		t.Fatal("missed or excessive payout")
	}
	settle()
	if leader.Ledger.Snapshot().Minted != expect {
		t.Fatal("duplicate payout")
	}
}
