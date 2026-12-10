package chainnet

import (
	"context"
	"path/filepath"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/wallet"
)

// Feed five replicas a synthetic history of 24 quorum-certified storage rounds.
// From that point all grants, vote submissions, and idle opening/closing blocks
// go through the normal network service, with only the scheduler clock advanced.
func TestCommitteePricingVoteIdleCalendar(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg := ledger.Config{ChainID: policy.PublicBetaPrefix + "calendar-committee", GenesisTime: time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC).Unix()}
	signers := []*wallet.Wallet{freshWallet(t), freshWallet(t), freshWallet(t)}
	sort.Slice(signers, func(i, j int) bool { return signers[i].Address() < signers[j].Address() })
	for _, w := range signers {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	first := uint64(10 * 365 * 86400 / cfg.SlotSeconds())
	end := first + uint64(30*86400/cfg.SlotSeconds())
	var unix atomic.Int64
	at := func(slot uint64) { unix.Store(cfg.GenesisTime + int64(slot+1)*cfg.SlotSeconds()) }
	now := func() time.Time { return time.Unix(unix.Load(), 0) }
	at(first - 1)
	var nodes []*Service
	var users []*wallet.Wallet
	for i := 0; i < 5; i++ {
		w := freshWallet(t)
		users = append(users, w)
		n := rpcNode(t, w, nil)
		l, err := ledger.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var engine *rewards.Engine
		if i < 3 {
			engine, err = rewards.New(rewards.Config{Ledger: l, Signer: signers[i], Verifier: unusedProofVerifier{}, Now: now})
			if err != nil {
				t.Fatal(err)
			}
		}
		dir := t.TempDir()
		s, err := New(n, w, l, engine, filepath.Join(dir, "ledger.json"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		s.committeeClock = now
		if i < 3 {
			v, err := ledger.OpenVoter(dir, l, signers[i])
			if err != nil {
				t.Fatal(err)
			}
			if err = s.EnableCommittee(v, signers[i]); err != nil {
				t.Fatal(err)
			}
		}
		for _, other := range nodes {
			if err = n.Connect(ctx, other.Node.Addresses()[0]); err != nil {
				t.Fatal(err)
			}
		}
		nodes = append(nodes, s)
	}
	// Storage credits belong to participant wallets, independent of consensus keys.
	var weights []ledger.HostWeight
	for i, w := range users {
		size := uint64(1024)
		if i < 2 {
			size = 4096
		}
		weights = append(weights, ledger.HostWeight{Address: w.Address(), Bytes: size})
	}
	for slot := first - 24; slot < first; slot++ {
		block, err := nodes[0].Ledger.MakeBlock(slot, nil, weights)
		if err != nil {
			t.Fatal(err)
		}
		v := nodes[0].committeeVoter()
		ballot, err := v.NextBallot(v.Promised())
		if err != nil {
			t.Fatal(err)
		}
		var quorum []ledger.Promise
		for _, s := range nodes[:2] {
			p, _, err := s.committeeVoter().Prepare(block.Height, block.PreviousHash, ballot)
			if err != nil {
				t.Fatal(err)
			}
			quorum = append(quorum, p)
		}
		certified := block
		for _, s := range nodes[:2] {
			a, err := s.committeeVoter().Accept(block, now(), ballot, quorum)
			if err != nil {
				t.Fatal(err)
			}
			certified.Certificate = append(certified.Certificate, a)
		}
		for _, s := range nodes {
			if err := s.applyCertificate(certified); err != nil {
				t.Fatal(err)
			}
		}
	}
	locked := nodes[3].Ledger.PriceGovernance(users[3].Address())
	openDate := time.Unix(cfg.GenesisTime+int64(first+1)*cfg.SlotSeconds(), 0).UTC().Format(time.RFC3339)
	closeDate := time.Unix(cfg.GenesisTime+int64(end+1)*cfg.SlotSeconds(), 0).UTC().Format(time.RFC3339)
	if locked.Status != "Locked" || locked.Eligible || locked.WindowOpensAt != openDate || locked.WindowClosesAt != closeDate {
		t.Fatalf("incorrect window before opening: %+v", locked)
	}
	early, _ := ledger.NewPriceVote(cfg, users[0], 60_000_000, first, 1)
	if _, err := nodes[0].Submit(ctx, "", early); err == nil {
		t.Fatal("premature vote accepted")
	}
	at(first)
	if err := nodes[0].SettleCommitteeStorage(ctx); err != nil {
		t.Fatal(err)
	}
	for i, s := range nodes {
		view := s.Ledger.PriceGovernance(users[i].Address())
		if view.Status != "Open" || !view.Eligible || view.Voters != 0 || view.EligibleHosts != 5 {
			t.Fatalf("idle network did not open vote: %+v", view)
		}
	}
	if nodes[0].Ledger.PriceGovernance(signers[0].Address()).Eligible {
		t.Fatal("mere validator membership conferred voting power")
	}
	claimDone := make(chan error, 1)
	go func() { claimDone <- nodes[4].RequestWelcome(ctx, "") }()
	for i, w := range users {
		price := ledger.Amount(45_000_000)
		if i < 2 {
			price = 60_000_000
		}
		vote, err := ledger.NewPriceVote(cfg, w, price, first, 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = nodes[i].Submit(ctx, "", vote); err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			snapshot := nodes[4].Ledger.PriceGovernance(users[0].Address())
			if snapshot.Voters != 3 || snapshot.ParticipationBps != 8181 || snapshot.ProposedPrice != "0.60000000" {
				t.Fatalf("bad partial result: %+v", snapshot)
			}
		}
	}
	if err := <-claimDone; err != nil {
		t.Fatalf("activation overlapping votes: %v", err)
	}
	repeat, err := ledger.NewPriceVote(cfg, users[0], 60_000_000, first, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = nodes[0].Submit(ctx, "", repeat); err == nil {
		t.Fatal("second ballot counted for same wallet")
	}
	at(end)
	if err = nodes[0].SettleCommitteeStorage(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = nodes[0].Submit(ctx, "", repeat); err == nil {
		t.Fatal("late ballot accepted")
	}
	for _, s := range nodes {
		view := s.Ledger.PriceGovernance(users[0].Address())
		quote, err := s.Ledger.MonthlyStoragePrice(1_000_000_000)
		if err != nil || view.Status != "Locked" || view.Result != "Approved" || view.CurrentPrice != "0.60000000" || view.PreviousVoters != 5 || view.PreviousParticipationBps != 10000 || quote != 600000 || s.Ledger.Tip() != nodes[0].Ledger.Tip() {
			t.Fatalf("closing at tip %s: %+v, quote %d (%v)", s.Ledger.Tip(), view, quote, err)
		}
	}
	t.Logf("%s to %s (UTC), all five wallet votes and tips verified; two 0.60 ballots with greater weight prevailed over three 0.45 ballots", openDate, closeDate)
}
