package chainnet

import (
	"context"
	"sort"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/wallet"
)

// Three real loopback RPC services with independent wallets, voters and
// ledgers. Inject signed observations (rather than allocating three vaults)
// to focus on the rejoin protocol and replaying overlapping intervals.
func TestSoloCommitteeRejoin(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	seats := []*wallet.Wallet{freshWallet(t), freshWallet(t), freshWallet(t)}
	sort.Slice(seats, func(i, j int) bool { return seats[i].Address() < seats[j].Address() })
	now := time.Now().UTC().Truncate(time.Hour)
	cfg := ledger.Config{ChainID: policy.PublicBetaPrefix + "solo-rejoin", GenesisTime: now.Add(-time.Hour).Unix(), TestStarter: seats[0].Address(), EconomyVersion: ledger.DualEconomyVersion}
	for _, w := range seats {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	services := make([]*Service, 3)
	for i, seat := range seats {
		host := freshWallet(t)
		n := rpcNode(t, host, nil)
		l, err := ledger.New(cfg)
		check(err)
		engine, err := rewards.New(rewards.Config{Ledger: l, Signer: seat, Verifier: n, Now: func() time.Time { return now }})
		check(err)
		s, err := New(n, host, l, engine, "")
		check(err)
		s.committeeClock = func() time.Time { return now }
		v, err := ledger.OpenVoter(t.TempDir(), l, seat)
		check(err)
		check(s.EnableCommittee(v, seat))
		t.Cleanup(s.Close)
		check(s.InitSoloJournal(t.TempDir()))
		services[i] = s
		if i == 0 {
			check(s.AdvanceTestStart(ctx, func(context.Context) bool { return true }, func() int64 { return 5_000_000_000 }))
			if _, err = s.soloCandidate(nil); err == nil {
				t.Fatal("solo deferred settlement during startup")
			}
		} else {
			for _, other := range services[:i] {
				check(n.Connect(ctx, other.Node.Addresses()[0]))
			}
			_, err = s.Sync(ctx, "")
			check(err)
			check(s.RequestWelcome(ctx, ""))
		}
	}
	coordinator, a, b := services[0], services[1], services[2]
	for _, s := range services {
		_, err := s.Sync(ctx, "")
		check(err)
	}
	sign := func(s *Service, slot, gb uint64) capacityReport {
		r := capacityReport{Slot: slot, Bytes: gb * 1_000_000_000, Seat: s.committeeSigner.PublicKey(), Host: s.wallet.PublicKey(), Peer: s.Node.ID(), Genesis: GenesisID(cfg)}
		if !setSoloAnchor(s.Ledger, &r) {
			t.Fatal("missing anchor")
		}
		r.SeatSig = s.committeeSigner.Sign(r.payload())
		r.HostSig = s.wallet.Sign(r.payload())
		return r
	}
	add := func(s *Service, r capacityReport) {
		s.solo.mu.Lock()
		defer s.solo.mu.Unlock()
		s.solo.pending = append(s.solo.pending, r)
		s.solo.projected += cfg.HourlyEmission(r.Slot)
	}
	const first = 20
	for n := range uint64(soloBatch + 1) {
		add(a, sign(a, first+n, 5))
	}
	add(b, sign(b, first, 10))
	r1, r2 := *a.soloReport(), *b.soloReport()
	// Unauthenticated membership checks must not receive journal pages.
	res, err := coordinator.call(ctx, a.Node.ID(), request{Method: "committee-member"})
	check(err)
	if len(res.SoloPage) > 0 {
		t.Fatal("journal leaked to ordinary discovery")
	}
	if _, err = a.soloCandidate([]capacityReport{r2}); err == nil {
		t.Fatal("omitted own pending observation")
	}
	if _, err = a.soloCandidate([]capacityReport{sign(b, first+1, 5)}); err == nil {
		t.Fatal("skipped earlier pending observation")
	}
	changed := r1
	changed.Bytes += 1_000_000_000
	wrongDomain := r1
	wrongDomain.Solo = false
	badAnchor := r1
	badAnchor.Parent = cfg.TestStarter
	badAnchor.SeatSig = seats[1].Sign(badAnchor.payload())
	badAnchor.HostSig = a.wallet.Sign(badAnchor.payload())
	future, _ := rewards.LatestCompletedSlot(cfg, now)
	for name, rs := range map[string][]capacityReport{
		"duplicate": {r1, r1}, "altered": {changed}, "unbound": {badAnchor}, "normal": {wrongDomain},
		"unclosed": {sign(b, future+1, 10)}, "mixed intervals": {r1, sign(b, first+1, 10)},
	} {
		if _, err = coordinator.soloCandidate(rs); err == nil {
			t.Fatalf("accepted %s", name)
		}
	}
	valid, err := coordinator.soloCandidate([]capacityReport{r1, r2})
	check(err)
	p := committeeProposal{Block: valid, Storage: true, Capacity: []capacityReport{r1, r2}}
	check(coordinator.verifyCommitteeProposal(ctx, p))
	p.Block.VerifiedHosts[0].Bytes++
	if coordinator.verifyCommitteeProposal(ctx, p) == nil {
		t.Fatal("accepted unequal reward allocation")
	}
	// A transfer submitted before the background reconciliation must not
	// move the clock past any pending observation.
	tx, err := ledger.NewTransfer(cfg, coordinator.wallet, a.wallet.Address(), ledger.AtomsPerIBR/4, 1)
	check(err)
	_, err = coordinator.Submit(ctx, "", tx)
	check(err)
	if coordinator.Ledger.NextWelcomeSlot() > first {
		t.Fatal("transfer erased earlier pending rewards")
	}
	oldHeight := coordinator.Ledger.Height()
	base := coordinator.Ledger.Totals().Minted
	check(coordinator.SettleCommitteeStorage(ctx))
	if coordinator.Ledger.Height() != oldHeight+soloBatch {
		t.Fatal("first batch did not stop at limit", coordinator.Ledger.Height(), oldHeight)
	}
	if count, _ := a.SoloPending(); count != 1 {
		t.Fatal("unexpected remaining local observations", count)
	}
	check(coordinator.SettleCommitteeStorage(ctx))
	if _, err = coordinator.soloCandidate([]capacityReport{r1}); err == nil {
		t.Fatal("replayed a certified slot")
	}
	if coordinator.Ledger.Height() != oldHeight+soloBatch+1 {
		t.Fatal("missing second batch")
	}
	firstPayout, ok := coordinator.Ledger.PayoutsAt(oldHeight + 1)
	aShare, bShare := firstPayout[a.wallet.Address()], firstPayout[b.wallet.Address()]
	if !ok || aShare+bShare != cfg.HourlyEmission(first) || aShare != (cfg.HourlyEmission(first)+1)/3 {
		t.Fatal("did not split one slot by capacity", firstPayout)
	}
	want := base
	for n := range uint64(soloBatch + 1) {
		want += cfg.HourlyEmission(first + n)
		block, _ := coordinator.Ledger.BlockAt(oldHeight + n + 1)
		if block.Slot != first+n || len(block.Certificate) < cfg.Quorum() {
			t.Fatal("missing ordered quorum proof")
		}
	}
	for _, s := range services {
		_, err = s.Sync(ctx, "")
		check(err)
		if count, amount := s.SoloPending(); count != 0 || amount != 0 || s.Ledger.Tip() != coordinator.Ledger.Tip() || s.Ledger.Totals().Minted != want {
			t.Fatalf("divergent settlement, %d pending, projected %d, issued %d want %d", count, amount, s.Ledger.Totals().Minted, want)
		}
	}
}
