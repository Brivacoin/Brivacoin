package ledger

import (
	"bytes"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/wallet"
)

// Five independent journals and ledgers, minority isolation, restart, and a
// late joiner replaying real activation and payment blocks.
func TestCommitteeIndependentSettlementAfterFirstNodeStops(t *testing.T) {
	testCommitteeContinuity(t, 5, false)
}
func TestThreeAddressCommitteeContinuity(t *testing.T) {
	testCommitteeContinuity(t, 3, true)
}
func testCommitteeContinuity(t *testing.T, n int, addresses bool) {
	wallets := make([]*wallet.Wallet, n)
	cfg := Config{ChainID: "ibr-committee-acceptance", GenesisTime: 0}
	for i := range wallets {
		wallets[i] = testWallet(t)
		if addresses {
			cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, wallets[i].Address())
		} else {
			cfg.Committee = append(cfg.Committee, wallets[i].PublicKey())
		}
	}
	sort.Strings(cfg.CommitteeAddresses)
	sort.Slice(cfg.Committee, func(i, j int) bool { return bytes.Compare(cfg.Committee[i], cfg.Committee[j]) < 0 })
	chains := make([]*Ledger, n)
	voters := make([]*Voter, n)
	dirs := make([]string, n)
	now := time.Unix(SecondsPerSlot, 0)
	for i := range wallets {
		var err error
		if chains[i], err = New(cfg); err != nil {
			t.Fatal(err)
		}
		dirs[i] = t.TempDir()
		if voters[i], err = OpenVoter(dirs[i], chains[i], wallets[i]); err != nil {
			t.Fatal(err)
		}
		defer func(i int) { voters[i].Close() }(i)
	}
	welcome, err := chains[1].MakeWelcomeBlock(0, wallets[1].Address())
	if err != nil {
		t.Fatal(err)
	}
	alternative, _ := chains[1].MakeWelcomeBlock(0, wallets[0].Address())
	var lastPromises []Promise
	var floor uint64
	certify := func(b Block, prepare, active []int) Block {
		t.Helper()
		ballot, err := voters[prepare[0]].NextBallot(floor)
		if err != nil {
			t.Fatal(err)
		}
		floor = ballot
		lastPromises = nil
		for _, i := range prepare {
			p, _, err := voters[i].Prepare(b.Height, b.PreviousHash, ballot)
			if err != nil {
				t.Fatal(err)
			}
			lastPromises = append(lastPromises, p)
		}
		var cert []Attestation
		for _, i := range active {
			att, err := voters[i].Accept(b, now, ballot, lastPromises)
			if err != nil {
				t.Fatal(err)
			}
			cert = append(cert, att)
		}
		b.Certificate = cert
		return b
	}
	// First signer on the minority side cannot certify its candidate.
	var all []int
	for i := range voters {
		all = append(all, i)
	}
	partial := certify(alternative, all, []int{0})
	if err := chains[0].ApplyBlock(partial, now); err == nil {
		t.Fatal("minority finalized")
	}
	if other, err := OpenVoter(dirs[0], chains[0], wallets[0]); err == nil {
		other.Close()
		t.Fatal("parallel signing process opened")
	}
	if err := voters[0].Close(); err != nil {
		t.Fatal(err)
	}
	if voters[0], err = OpenVoter(dirs[0], chains[0], wallets[0]); err != nil {
		t.Fatal(err)
	}
	if recovered, ok := voters[0].Pending(1); !ok || recovered.Hash() != alternative.Hash() {
		t.Fatal("lost vote across restart")
	}
	if _, err := voters[0].Accept(welcome, now, floor, lastPromises); err == nil {
		t.Fatal("crash allowed conflicting vote")
	}
	voters[0].Close()
	var others []int
	for i := 1; i < n; i++ {
		others = append(others, i)
	}
	grant := certify(welcome, others, others)
	corrupt := cloneBlock(grant)
	corrupt.Certificate[0] = corrupt.Certificate[1]
	if err := chains[1].ApplyBlock(corrupt, now); err == nil {
		t.Fatal("accepted repeated signer")
	}
	corrupt = cloneBlock(grant)
	corrupt.Certificate[0].Signature[0] ^= 1
	if err := chains[1].ApplyBlock(corrupt, now); err == nil {
		t.Fatal("accepted altered certificate")
	}
	for _, i := range others {
		if err := chains[i].ApplyBlock(grant, now); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := NewTransfer(cfg, wallets[1], wallets[n-1].Address(), 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	pay, err := chains[1].MakeBlock(0, []Transaction{tx}, nil)
	if err != nil {
		t.Fatal(err)
	}
	payment := certify(pay, others, others)
	for _, i := range others {
		if err := chains[i].ApplyBlock(payment, now); err != nil {
			t.Fatal(err)
		}
	}
	// A payment settles before this slot's proof. A second payment after
	// the proof also succeeds, but an additional proof would mint twice.
	proof, err := chains[1].MakeBlock(0, nil, []HostWeight{{wallets[1].Address(), 4 * 1024 * 1024}})
	if err != nil {
		t.Fatal(err)
	}
	proof = certify(proof, others, others)
	for _, i := range others {
		if err := chains[i].ApplyBlock(proof, now); err != nil {
			t.Fatal(err)
		}
	}
	extra, _ := chains[1].MakeBlock(0, nil, proof.VerifiedHosts)
	if err := chains[1].ValidateProposal(extra, now); err == nil {
		t.Fatal("duplicate same-slot rewards")
	}
	nextTx, err := NewTransfer(cfg, wallets[1], wallets[n-1].Address(), 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	nextPay, err := chains[1].MakeBlock(0, []Transaction{nextTx}, nil)
	if err != nil {
		t.Fatal(err)
	}
	nextPay = certify(nextPay, others, others)
	for _, i := range others {
		if err := chains[i].ApplyBlock(nextPay, now); err != nil {
			t.Fatal(err)
		}
	}

	path := filepath.Join(t.TempDir(), "ledger.json")
	for _, b := range []Block{grant, payment, proof, nextPay} {
		if err := chains[0].ApplyBlockAndSave(b, now, path); err != nil {
			t.Fatal(err)
		}
	}
	late, err := LoadAt(path, cfg, now)
	if err != nil || late.Tip() != chains[1].Tip() || late.Balance(wallets[n-1].Address()) != 2 {
		t.Fatalf("late replay: %v", err)
	}
	if addresses {
		cfg.CommitteeAddresses[0] = cfg.CommitteeAddresses[1]
	} else {
		cfg.Committee[0] = cfg.Committee[1]
	}
	if _, err := New(cfg); err == nil {
		t.Fatal("duplicate validator admitted")
	}
}

// A proposer that dies after obtaining enough approvals but before
// broadcasting the certificate must not leave an invisible conflicting fork.
func TestCommitteeRecoversHiddenQuorumAcrossBallots(t *testing.T) {
	f := newFixture(t)
	members := []*wallet.Wallet{f.validator, f.host, f.other}
	cfg := Config{ChainID: "ibr-committee-recovery-test"}
	for _, w := range members {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	sort.Strings(cfg.CommitteeAddresses)
	voters := make([]*Voter, len(members))
	chains := make([]*Ledger, len(members))
	for i, w := range members {
		l, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		chains[i] = l
		voters[i], err = OpenVoter(t.TempDir(), l, w)
		if err != nil {
			t.Fatal(err)
		}
		defer voters[i].Close()
	}
	now := time.Unix(SecondsPerSlot, 0)
	a, _ := chains[0].MakeWelcomeBlock(0, f.host.Address())
	b, _ := chains[1].MakeWelcomeBlock(0, f.bystander.Address())
	ballot, _ := voters[0].NextBallot(0)
	var p []Promise
	for _, v := range voters[:2] {
		pr, _, err := v.Prepare(1, a.PreviousHash, ballot)
		if err != nil {
			t.Fatal(err)
		}
		p = append(p, pr)
	}
	first := cloneBlock(a)
	for _, v := range voters[:2] {
		sig, err := v.Accept(a, now, ballot, p)
		if err != nil {
			t.Fatal(err)
		}
		first.Certificate = append(first.Certificate, sig)
	}
	voters[0].Close()
	later, err := voters[2].NextBallot(ballot)
	if err != nil {
		t.Fatal(err)
	}
	var recovery []Promise
	for _, v := range voters[1:] {
		pr, prior, err := v.Prepare(1, b.PreviousHash, later)
		if err != nil {
			t.Fatal(err)
		}
		recovery = append(recovery, pr)
		if pr.AcceptedBallot != 0 && (prior == nil || prior.Hash() != a.Hash()) {
			t.Fatal("missing recoverable hidden block")
		}
	}
	required, err := cfg.CheckPromises(1, a.PreviousHash, later, recovery)
	if err != nil || required != a.Hash() {
		t.Fatalf("wrong recovered value: %s %v", required, err)
	}
	if _, err := voters[2].Accept(b, now, later, recovery); err == nil {
		t.Fatal("finalized rival to hidden quorum")
	}
	if _, err := voters[1].Accept(a, now, ballot, p); err == nil {
		t.Fatal("accepted delayed preempted proposal")
	}
	second := cloneBlock(a)
	for _, v := range voters[1:] {
		sig, err := v.Accept(a, now, later, recovery)
		if err != nil {
			t.Fatal(err)
		}
		second.Certificate = append(second.Certificate, sig)
	}
	mixed := cloneBlock(first)
	mixed.Certificate[1] = second.Certificate[1]
	if err := chains[0].ApplyBlock(mixed, now); err == nil {
		t.Fatal("mixed-ballot certificate accepted")
	}
	if err := chains[0].ApplyBlock(first, now); err != nil {
		t.Fatal(err)
	}
	if err := chains[2].ApplyBlock(second, now); err != nil {
		t.Fatal(err)
	}
	if chains[0].Tip() != chains[2].Tip() {
		t.Fatal("failed convergence")
	}
}
