package chainnet

import (
	"context"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/wallet"
)

// Use separate libp2p hosts, signer key stores, ledger files and wallets.
// The signer stopped after onboarding is the first in proposal routing order.
func TestCommitteeFiveNodesFirstSignerOffline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	wallets := make([]*wallet.Wallet, 5)
	for i := range wallets {
		wallets[i] = freshWallet(t)
	}
	signers := []*wallet.Wallet{freshWallet(t), freshWallet(t), freshWallet(t)}
	sort.Slice(signers, func(i, j int) bool { return signers[i].Address() < signers[j].Address() })
	cfg := ledger.Config{ChainID: "ibr-test-committee-five", GenesisTime: time.Now().UTC().Truncate(time.Hour).Add(-12 * time.Hour).Unix()}
	for _, w := range signers {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	nodes := make([]*Service, 0, 5)
	dirs := make([]string, 5)
	add := func(i int) *Service {
		t.Helper()
		var l *ledger.Ledger
		var err error
		if dirs[i] == "" {
			dirs[i] = t.TempDir()
			l, err = ledger.New(cfg)
		} else {
			l, err = ledger.Load(filepath.Join(dirs[i], "ledger.json"), cfg)
		}
		if err != nil {
			t.Fatal(err)
		}
		n := rpcNode(t, wallets[i], nil)
		dir := dirs[i]
		s, err := New(n, wallets[i], l, nil, filepath.Join(dir, "ledger.json"))
		if err != nil {
			t.Fatal(err)
		}
		if i < 3 {
			v, err := ledger.OpenVoter(dir, l, signers[i])
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = v.Close() })
			if err = s.EnableCommittee(v, signers[i]); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(s.Close)
		for _, other := range nodes {
			if other != nil {
				if err = n.Connect(ctx, other.Node.Addresses()[0]); err != nil {
					t.Fatal(err)
				}
			}
		}
		return s
	}
	for i := 0; i < 4; i++ {
		nodes = append(nodes, add(i))
	}
	if err := nodes[3].RequestWelcome(ctx, ""); err != nil {
		t.Fatal(err)
	}
	// Simulate a coordinator that received a quorum for an activation, then lost
	// power before distributing a certificate. A fresh coordinator must recover
	// this exact accepted value before settling the different wallet's request.
	previouslyAccepted := freshWallet(t)
	b, err := nodes[0].Ledger.MakeWelcomeBlock(nodes[0].Ledger.NextWelcomeSlot(), previouslyAccepted.Address())
	if err != nil {
		t.Fatal(err)
	}
	proposer := nodes[0].committeeVoter()
	ballot, err := proposer.NextBallot(proposer.Promised())
	if err != nil {
		t.Fatal(err)
	}
	var promises []ledger.Promise
	for _, s := range nodes[:3] {
		p, _, err := s.committeeVoter().Prepare(b.Height, b.PreviousHash, ballot)
		if err != nil {
			t.Fatal(err)
		}
		promises = append(promises, p)
	}
	for _, s := range nodes[:2] {
		if _, err := s.committeeVoter().Accept(b, time.Now(), ballot, promises); err != nil {
			t.Fatal(err)
		}
	}
	stopped := nodes[0]
	stopped.Close()
	if err := stopped.Node.Close(); err != nil {
		t.Fatal(err)
	}
	nodes[0] = nil
	nodes = append(nodes, add(4))
	if err := nodes[4].RequestWelcome(ctx, ""); err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewTransfer(cfg, wallets[3], wallets[4].Address(), ledger.AtomsPerIBR/2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = nodes[3].Submit(ctx, "", tx); err != nil {
		t.Fatal(err)
	}
	for _, s := range nodes[1:] {
		if _, err = s.Sync(ctx, ""); err != nil {
			t.Fatal(err)
		}
		if s.Ledger.Height() != 4 || !s.Ledger.WelcomeClaimed(previouslyAccepted.Address()) || s.Ledger.Tip() != nodes[3].Ledger.Tip() || s.Ledger.Balance(wallets[4].Address()) != ledger.AtomsPerIBR*3/2 {
			t.Fatalf("diverged at height %d", s.Ledger.Height())
		}
	}
	// Repeated submission returns proof of the already-committed payment.
	if _, err = nodes[3].Submit(ctx, "", tx); err != nil || nodes[3].Ledger.Height() != 4 {
		t.Fatal("duplicate payment", err)
	}
	nodes[1].Close()
	_ = nodes[1].Node.Close()
	if err := nodes[2].RequestWelcome(ctx, ""); err == nil {
		t.Fatal("lone signer funded a new wallet")
	}
	if nodes[2].Ledger.Height() != 4 {
		t.Fatal("minority advanced history")
	}
	nodes[1] = nil
	nodes[0] = add(0)
	if _, err := nodes[0].Sync(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if nodes[0].Ledger.Tip() != nodes[2].Ledger.Tip() {
		t.Fatal("restarted voter did not catch up")
	}
	if err := nodes[2].RequestWelcome(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if nodes[0].Ledger.Height() != 5 || nodes[2].Ledger.Height() != 5 {
		t.Fatal("returning validator could not restore quorum")
	}
}
