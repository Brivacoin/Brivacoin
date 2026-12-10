package chainnet

import (
	"context"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/wallet"
)

// An ordinary wallet has a live voter journal and replica engine. Neither
// resource grants signing, custody admission, or replication authority.
func TestOpenCommitteeStandbyAndRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	seats := []*wallet.Wallet{freshWallet(t), freshWallet(t), freshWallet(t)}
	sort.Slice(seats, func(i, j int) bool { return seats[i].Address() < seats[j].Address() })
	cfg := ledger.Config{ChainID: policy.PublicBetaPrefix + "community-open-rpc", GenesisTime: time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour).Unix(), EconomyVersion: policy.HourlyDualVersion}
	for _, w := range seats {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var nodes []*Service
	for i := 0; i < 3; i++ {
		w := freshWallet(t)
		signer := w
		if i < 2 {
			signer = seats[i]
		}
		dir := t.TempDir()
		l, err := ledger.New(cfg)
		must(err)
		n := rpcNode(t, w, nil)
		engine, err := rewards.New(rewards.Config{Ledger: l, Signer: signer, Verifier: n, StatePath: filepath.Join(dir, "leases")})
		must(err)
		s, err := New(n, w, l, engine, filepath.Join(dir, "ledger.json"))
		must(err)
		t.Cleanup(s.Close)
		v, err := ledger.OpenVoter(dir, l, signer)
		must(err)
		must(s.EnableCommittee(v, signer))
		for _, other := range nodes {
			must(n.Connect(ctx, other.Node.Addresses()[0]))
		}
		nodes = append(nodes, s)
	}
	a, b, user := nodes[0], nodes[1], nodes[2]
	if user.ActiveValidator() || user.authorityEngine() || !a.ActiveValidator() || !a.authorityEngine() {
		t.Fatal("incorrect initial authority")
	}
	id := user.localIdentity()
	for _, req := range []request{{Method: "committee-member"}, {Method: "committee-storage-heads", Organizer: &id}, {Method: "committee-candidate", Organizer: &id, ParentHash: user.Ledger.Tip()}} {
		if _, err := a.call(ctx, user.Node.ID(), req); err == nil {
			t.Fatalf("standby served %s", req.Method)
		}
	}
	if _, err := user.call(ctx, a.Node.ID(), request{Method: "committee-storage-heads", Organizer: &id}); err == nil {
		t.Fatal("unqualified wallet fetched custody metadata")
	}
	org := a.bindIdentity(seats[0])
	if _, err := a.call(ctx, user.Node.ID(), request{Method: "committee-candidate", Organizer: &org, ParentHash: user.Ledger.Tip()}); err == nil {
		t.Fatal("unqualified wallet offered a seat")
	}

	// A structurally valid welcome lacking the claimant's proof must not
	// acquire a single evidence endorsement, even from a real organizer.
	block, err := a.Ledger.MakeWelcomeBlock(a.Ledger.NextWelcomeSlot(), user.wallet.Address())
	must(err)
	v := a.committeeVoter()
	ballot, err := v.NextBallot(v.Promised())
	must(err)
	req := request{Method: "committee-prepare", Organizer: &org, Ballot: ballot, Height: block.Height, ParentHash: block.PreviousHash, Proposal: &committeeProposal{Block: block}}
	if rep, err := a.call(ctx, b.Node.ID(), req); err == nil || rep.Approval != nil {
		t.Fatal("endorsed missing wallet activation evidence")
	}
	req.Proposal.Claim = &id
	var promises []ledger.Promise
	var approvals []ledger.Attestation
	for _, s := range nodes[:2] {
		rep, err := a.call(ctx, s.Node.ID(), req)
		must(err)
		if rep.Approval == nil || rep.Promise == nil || !cfg.VerifyApproval(block, *rep.Approval) {
			t.Fatal("missing independent evidence check")
		}
		promises = append(promises, *rep.Promise)
		approvals = append(approvals, *rep.Approval)
	}
	block.Approvals = []ledger.Attestation{approvals[0], approvals[0]}
	if cfg.CheckApprovals(block) {
		t.Fatal("one key counted twice")
	}
	block.Approvals = approvals
	if !cfg.CheckApprovals(block) {
		t.Fatal("valid approvals refused")
	}
	for _, s := range nodes[:2] {
		_, err := s.committeeVoter().Accept(block, time.Now(), ballot, promises)
		must(err)
	}
	// Lose the coordinator's certificate. A different request must first
	// finish the approved value without using the new claim as its evidence.
	must(b.RequestWelcome(ctx, ""))
	for _, s := range nodes {
		if !s.Ledger.WelcomeClaimed(user.wallet.Address()) || !s.Ledger.WelcomeClaimed(b.wallet.Address()) || s.Ledger.Height() != 2 {
			t.Fatal("recovery lost an approved activation")
		}
	}
	if user.ActiveValidator() || user.Ledger.EligibleValidator(user.wallet.Address()) {
		t.Fatal("activation alone promoted a user")
	}
	must(a.RotateValidators(ctx))
	if a.Ledger.Height() != 2 {
		t.Fatal("premature handover")
	}
}

func TestOpenCommitteeReplacementPrefersMissingSeat(t *testing.T) {
	addrs := []string{"a", "b", "c", "d"}
	if got := outgoingSeat(addrs, []member{{index: 0}, {index: 1}, {index: 3}}, "parent"); got != "c" {
		t.Fatalf("outgoing seat = %q", got)
	}
	var hints rotationState
	for i := 0; i < 50; i++ {
		hints.remember(string(rune('A' + i)))
	}
	if len(hints.standby) != 24 {
		t.Fatal("candidate hints not bounded")
	}
}
