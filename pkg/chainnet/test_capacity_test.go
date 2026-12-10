package chainnet

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/storage"
	"brivacoin.local/ibr/pkg/wallet"
)

func TestCapacityReportBinding(t *testing.T) {
	seats := []*wallet.Wallet{freshWallet(t), freshWallet(t), freshWallet(t)}
	cfg := ledger.Config{ChainID: policy.PublicBetaPrefix + "reports", EconomyVersion: ledger.DualEconomyVersion, TestStarter: seats[0].Address(), GenesisTime: time.Now().Truncate(time.Hour).Add(-time.Hour).Unix()}
	for _, w := range seats {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	sort.Strings(cfg.CommitteeAddresses)
	host, other := freshWallet(t), freshWallet(t)
	const slot = uint64(20)
	parent := strings.Repeat("a", 64)
	sign := func(r capacityReport, seat *wallet.Wallet) capacityReport {
		r.Seat = seat.PublicKey()
		r.Host = host.PublicKey()
		r.SeatSig = seat.Sign(r.payload())
		r.HostSig = host.Sign(r.payload())
		return r
	}
	report := sign(capacityReport{Genesis: GenesisID(cfg), Parent: parent, Slot: slot, Bytes: 5_000_000_000, Peer: "host-a"}, seats[0])
	if !report.valid(cfg, slot, parent) || report.valid(cfg, slot+1, parent) || report.valid(cfg, slot, "another tip") {
		t.Fatal("report did not bind the requested parent and slot")
	}
	for _, n := range []uint64{0, 4_000_000_000, 5_000_000_001, uint64(storage.MaxCapacity) + 1_000_000_000, ^uint64(0)} {
		r := report
		r.Bytes = n
		if sign(r, seats[0]).valid(cfg, slot, parent) {
			t.Errorf("accepted invalid signed byte count %d", n)
		}
	}
	upper := report
	upper.Bytes = uint64(storage.MaxCapacity)
	if !sign(upper, seats[0]).valid(cfg, slot, parent) {
		t.Fatal("rejected maximum reservation")
	}
	for name, mutate := range map[string]func(*capacityReport){
		"different genesis":        func(r *capacityReport) { r.Genesis = "another network"; *r = sign(*r, seats[0]) },
		"nonmember":                func(r *capacityReport) { *r = sign(*r, other) },
		"swapped host":             func(r *capacityReport) { r.Host = other.PublicKey() },
		"swapped seat":             func(r *capacityReport) { r.Seat = seats[1].PublicKey() },
		"truncated host":           func(r *capacityReport) { r.Host = r.Host[:2] },
		"truncated seat":           func(r *capacityReport) { r.Seat = r.Seat[:2] },
		"missing seat signature":   func(r *capacityReport) { r.SeatSig = nil },
		"missing wallet signature": func(r *capacityReport) { r.HostSig = nil },
		"missing peer":             func(r *capacityReport) { r.Peer = ""; *r = sign(*r, seats[0]) },
		"long peer":                func(r *capacityReport) { r.Peer = strings.Repeat("X", 129); *r = sign(*r, seats[0]) },
		"changed peer":             func(r *capacityReport) { r.Peer = "host-b" },
		"changed capacity":         func(r *capacityReport) { r.Bytes = 9_000_000_000 },
	} {
		t.Run(name, func(t *testing.T) {
			r := report
			mutate(&r)
			if r.valid(cfg, slot, parent) {
				t.Fatal("accepted invalid capacity report")
			}
		})
	}
}

// Verify a pair of remote reports at a third, unallocated witness. No disk
// reservation is needed to exercise evidence validation or ledger arithmetic.
func newCapacityWitness(t *testing.T, verifier rewards.Verifier) (*Service, []*wallet.Wallet, []*wallet.Wallet, func(ledger.Block)) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Truncate(time.Hour)
	seats := []*wallet.Wallet{freshWallet(t), freshWallet(t), freshWallet(t)}
	hosts := []*wallet.Wallet{freshWallet(t), freshWallet(t), freshWallet(t)}
	cfg := ledger.Config{ChainID: policy.PublicBetaPrefix + "weights", EconomyVersion: ledger.DualEconomyVersion, TestStarter: seats[0].Address(), GenesisTime: now.Add(-time.Hour).Unix()}
	for _, w := range seats {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	sort.Strings(cfg.CommitteeAddresses)
	l, err := ledger.New(cfg)
	check(err)
	n := rpcNode(t, hosts[2], nil)
	if verifier == nil {
		verifier = n
	}
	e, err := rewards.New(rewards.Config{Ledger: l, Signer: seats[2], Verifier: verifier, Now: func() time.Time { return now }})
	check(err)
	s := &Service{Ledger: l, Node: n, Engine: e, committeeSigner: seats[2], wallet: hosts[2], committeeClock: func() time.Time { return now }}
	var voters []*ledger.Voter
	for _, w := range seats[:2] {
		v, err := ledger.OpenVoter(t.TempDir(), l, w)
		check(err)
		t.Cleanup(func() { _ = v.Close() })
		voters = append(voters, v)
	}
	certify := func(b ledger.Block) {
		t.Helper()
		ballot, err := voters[0].NextBallot(voters[0].Promised())
		check(err)
		var promises []ledger.Promise
		for _, v := range voters {
			p, _, err := v.Prepare(b.Height, b.PreviousHash, ballot)
			check(err)
			promises = append(promises, p)
		}
		var cert []ledger.Attestation
		for _, v := range voters {
			a, err := v.Accept(b, now, ballot, promises)
			check(err)
			cert = append(cert, a)
		}
		b.Certificate = cert
		check(l.ApplyBlock(b, now))
	}
	for _, w := range hosts[:2] {
		if s.SharedCapacityEnabled() {
			t.Fatal("capacity enabled before the second welcome")
		}
		b, err := l.MakeWelcomeBlock(l.NextWelcomeSlot(), w.Address())
		check(err)
		certify(b)
	}
	return s, seats, hosts, certify
}

func TestCapacityCommitteeWeights(t *testing.T) {
	s, seats, hosts, certify := newCapacityWitness(t, nil)
	l, n := s.Ledger, s.Node
	cfg, now := l.Config(), s.committeeClock()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	slot, ok := rewards.LatestCompletedSlot(cfg, now)
	parent := l.Tip()
	if !ok || !s.capacityWindow(slot, parent) || !s.capacityWindow(slot-1, parent) || s.capacityWindow(slot-2, parent) || s.capacityWindow(slot+1, parent) || s.capacityWindow(slot, "another tip") {
		t.Fatal("incorrect capacity window")
	}
	report := func(i, j int, peer string, gb uint64) capacityReport {
		r := capacityReport{Genesis: GenesisID(cfg), Parent: parent, Slot: slot, Bytes: gb * 1_000_000_000, Peer: peer, Host: hosts[j].PublicKey(), Seat: seats[i].PublicKey()}
		r.SeatSig = seats[i].Sign(r.payload())
		r.HostSig = hosts[j].Sign(r.payload())
		return r
	}
	a, b := report(0, 0, "peer-a", 5), report(1, 1, "peer-b", 10)
	for name, reports := range map[string][]capacityReport{
		"single signer": {a}, "duplicate attestation": {a, a}, "repeated seat": {a, report(0, 1, "peer-b", 10)}, "repeated wallet": {a, report(1, 0, "peer-b", 10)}, "repeated peer": {a, report(1, 1, "peer-a", 10)}, "unregistered wallet": {a, report(1, 2, "peer-b", 10)}, "wrong local reservation": {a, report(2, 1, n.ID(), 10)}, "oversize roster": {a, b, a, b},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := s.storageCandidate(context.Background(), slot, parent, reports); err == nil {
				t.Fatal("invalid round accepted")
			}
		})
	}
	first, err := s.storageCandidate(context.Background(), slot, parent, []capacityReport{a, b})
	check(err)
	second, err := s.storageCandidate(context.Background(), slot, parent, []capacityReport{b, a})
	check(err)
	if first.Hash() != second.Hash() || len(first.VerifiedHosts) != 2 {
		t.Fatal("weights not deterministic")
	}
	for _, h := range first.VerifiedHosts {
		if h.Bytes != map[string]uint64{hosts[0].Address(): a.Bytes, hosts[1].Address(): b.Bytes}[h.Address] {
			t.Fatal("incorrect reservation weight")
		}
	}
	certify(first)
	emission := cfg.HourlyEmission(slot)
	small, large := l.Balance(hosts[0].Address())-ledger.WelcomeAmount, l.Balance(hosts[1].Address())-ledger.WelcomeAmount
	if small+large != emission || small != (emission+1)/3 || s.capacityWindow(slot, parent) {
		t.Fatal("wrong weighted payout, total, or replayed parent")
	}
}

// Simulate one unresponsive host while a different wallet completes a file.
type heldStorageProof struct {
	data     []byte
	sleeping string
	started  chan struct{}
	calls    atomic.Int32
}

func (v *heldStorageProof) RequestProof(ctx context.Context, peer, hash string, index uint32) (proof.Proof, error) {
	if peer == v.sleeping {
		select {
		case v.started <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return proof.Proof{}, ctx.Err()
	}
	if v.calls.Add(1) == 1 {
		// The upload has not reached this host yet. No manual resume should be needed.
		return proof.Proof{}, context.DeadlineExceeded
	}
	return proof.Build(v.data, index)
}

func TestCapacitySlotIgnoresSleepingUpload(t *testing.T) {
	v := &heldStorageProof{data: []byte("ciphertext with a sixteen-byte tag"), started: make(chan struct{}, 1)}
	s, seats, hosts, certify := newCapacityWitness(t, v)
	l, e := s.Ledger, s.Engine
	cfg := l.Config()
	slot, _ := rewards.LatestCompletedSlot(cfg, s.committeeClock())
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	v.sleeping = rpcNode(t, hosts[0], nil).ID()
	register := func(payer, holder int, peer string) ledger.Transaction {
		a := rewards.Assignment{Hash: fmt.Sprintf("%x", sha256.Sum256(v.data)), Root: proof.MerkleRoot(v.data), Size: uint32(len(v.data)), PeerID: peer, Address: hosts[holder].Address()}
		lease := rewards.Lease{StartSlot: slot - 1, EndSlot: cfg.LeaseEndForTerm(slot-1, false), LogicalBytes: uint64(len(v.data) - 16), Assignments: []rewards.Assignment{a}}
		check(lease.Sign(cfg, hosts[payer]))
		price, err := l.StoragePriceForTerm(lease.LogicalBytes, false)
		check(err)
		tx, err := ledger.NewStoragePaymentForTerm(cfg, hosts[payer], price, 1, lease.ID, lease.Weights(), lease.LogicalBytes, false)
		check(err)
		check(e.Register(lease, tx))
		return tx
	}
	stuck := register(1, 0, v.sleeping)
	fast := register(0, 1, rpcNode(t, hosts[1], nil).ID())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); e.RunCapacityProofs(ctx) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Error("proof worker stalled at shutdown")
		}
	}()
	select {
	case <-v.started:
	case <-time.After(3 * time.Second):
		t.Fatal("missing background challenge")
	}
	until := time.Now().Add(5 * time.Second)
	for {
		ready, _ := e.ReadyCapacity(slot - 1)
		if len(ready) == 1 && ready[0].ID() == fast.ID() {
			break
		}
		if time.Now().After(until) {
			t.Fatal("unrelated wallet blocked by sleeping destination")
		}
		time.Sleep(time.Millisecond * 5)
	}
	reports := func(at uint64, idsA, idsB []string) []capacityReport {
		var out []capacityReport
		for i, ids := range [][]string{idsA, idsB} {
			r := capacityReport{Genesis: GenesisID(cfg), Parent: l.Tip(), Slot: at, Bytes: 5_000_000_000, Peer: fmt.Sprintf("peer-%d", i), Host: hosts[i].PublicKey(), Seat: seats[i].PublicKey(), Ready: ids}
			r.SeatSig = seats[i].Sign(r.payload())
			r.HostSig = hosts[i].Sign(r.payload())
			out = append(out, r)
		}
		return out
	}
	bad := []string{stuck.ID()}
	if _, err := s.storageCandidate(ctx, slot-1, l.Tip(), reports(slot-1, bad, bad)); err == nil {
		t.Fatal("trusted remote proof claims without verifying local storage")
	}
	good := []string{fast.ID()}
	started := time.Now()
	first, err := s.storageCandidate(ctx, slot-1, l.Tip(), reports(slot-1, good, nil))
	check(err)
	if time.Since(started) > time.Second || len(first.Transactions) != 0 || len(first.VerifiedHosts) != 2 {
		t.Fatal("capacity slot waited for proofs or charged a fee without agreement")
	}
	certify(first)
	if l.Balance(hosts[0].Address()) <= ledger.WelcomeAmount {
		t.Fatal("capacity rewards stopped")
	}
	evidence := reports(slot, good, good)
	next, err := s.storageCandidate(ctx, slot, l.Tip(), evidence)
	check(err)
	check(s.verifyCommitteeStorage(ctx, next, evidence))
	if len(next.Transactions) != 1 || next.Transactions[0].ID() != fast.ID() {
		t.Fatal("verified payment failed to settle")
	}
	certify(next)
	if !l.StoragePaid(fast.ContractID) || l.StoragePaid(stuck.ContractID) {
		t.Fatal("wrong upload paid")
	}
	if ready, _ := e.ReadyCapacity(slot); len(ready) != 0 {
		t.Fatal("paid transaction still ready")
	}
	time.Sleep(1100 * time.Millisecond)
	if v.calls.Load() != rewards.SamplesPerShard+1 {
		t.Fatalf("paid reservation prompted repeated proofs, %d reads", v.calls.Load())
	}
}

func TestCommonCapacityRequiresOneConsistentPair(t *testing.T) {
	seats := []*wallet.Wallet{freshWallet(t), freshWallet(t), freshWallet(t)}
	sort.Slice(seats, func(i, j int) bool { return seats[i].Address() < seats[j].Address() })
	var cfg ledger.Config
	for _, s := range seats {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, s.Address())
	}
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	r := []capacityReport{{Seat: seats[0].PublicKey(), Ready: []string{a, b}}, {Seat: seats[1].PublicKey(), Ready: []string{a}}, {Seat: seats[2].PublicKey(), Ready: []string{b}}}
	for i := 0; i < 2; i++ {
		ids, _ := commonCapacity(cfg, r, nil)
		if !slices.Equal(ids, []string{a}) {
			t.Fatal("different voters needed for different payments or unstable order")
		}
		slices.Reverse(r)
	}
}
