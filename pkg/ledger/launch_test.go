package ledger

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/launchproof"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

func launchFixture(t *testing.T) (Config, []*wallet.Wallet) {
	t.Helper()
	operators := []*wallet.Wallet{testWallet(t), testWallet(t), testWallet(t)}
	sort.Slice(operators, func(i, j int) bool { return operators[i].Address() < operators[j].Address() })
	cfg := Config{ChainID: launchPrefix + "1-" + strings.Repeat("a", 24), GenesisTime: 36000, EconomyVersion: policy.HourlyDualVersion}
	for _, w := range operators {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	return cfg, operators
}

func TestLaunchQuorumRecoveryAndReplay(t *testing.T) {
	cfg, operators := launchFixture(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	if cfg.LaunchOperator() != operators[1].Address() {
		t.Fatal("incorrect operator")
	}
	for _, id := range []string{"3-" + strings.Repeat("0", 24), "00-" + strings.Repeat("0", 24), "1-xyz", "1-" + strings.Repeat("x", 24)} {
		bad := cfg
		bad.ChainID = launchPrefix + id
		if _, err := New(bad); err == nil {
			t.Fatal("invalid operator profile was accepted", id)
		}
	}
	old := cfg
	old.ChainID = policy.PublicBetaPrefix + "community-open-" + strings.Repeat("a", 24)
	oldLedger, err := New(old)
	must(err)
	start := time.Unix(cfg.GenesisTime, 0)
	now := start.Add(365*24*time.Hour + 10*time.Second)
	if _, err = oldLedger.MakeLaunchBlock(launchproof.Page{}, now); err == nil {
		t.Fatal("old profile accepted a launch block")
	}
	l, err := New(cfg)
	must(err)
	if closed, hours, next := l.LaunchProgress(); closed || hours != 0 || next != 0 {
		t.Fatal("genesis already closed")
	}
	if _, err = l.MakeLaunchBlock(launchproof.Page{}, start.Add(9*time.Second)); err == nil {
		t.Fatal("boundary before first complete slot")
	}
	candidate, err := l.MakeLaunchBlock(launchproof.Page{}, now)
	must(err)
	if candidate.Slot != 8760*360 {
		t.Fatal(candidate.Slot)
	}
	ordinary, err := l.MakeWelcomeBlock(0, operators[0].Address())
	must(err)
	if l.ValidateProposal(ordinary, now) == nil {
		t.Fatal("welcome bypassed launch closure")
	}
	if l.ValidateProposal(candidate, now.Add(-time.Second)) == nil {
		t.Fatal("accepted a future boundary")
	}
	if l.ValidateProposal(candidate, now.Add(time.Hour)) == nil {
		t.Fatal("approved stale boundary")
	}
	mixed := cloneBlock(candidate)
	mixed.VerifiedHosts = []HostWeight{{Address: operators[2].Address(), Bytes: 1024}}
	if l.ValidateProposal(mixed, now) == nil {
		t.Fatal("combined rewards with boundary")
	}
	must(l.ValidateProposal(candidate, now))
	var voters []*Voter
	for _, w := range operators[:2] {
		v, err := OpenVoter(t.TempDir(), l, w)
		must(err)
		defer v.Close()
		voters = append(voters, v)
	}
	prepare := func() (uint64, []Promise) {
		t.Helper()
		ballot, err := voters[0].NextBallot(0)
		must(err)
		var promises []Promise
		for _, v := range voters {
			p, _, err := v.Prepare(candidate.Height, candidate.PreviousHash, ballot)
			must(err)
			promises = append(promises, p)
		}
		return ballot, promises
	}
	ballot, promises := prepare()
	b := cloneBlock(candidate)
	for _, w := range operators[:2] {
		approval, err := cfg.SignApproval(candidate, w)
		must(err)
		b.Approvals = append(b.Approvals, approval)
	}
	if _, err = voters[0].Accept(b, now.Add(time.Hour), ballot, promises); err == nil {
		t.Fatal("fresh vote for stale boundary")
	}
	oneVote, err := voters[0].Accept(b, now, ballot, promises)
	must(err)
	unconfirmed := cloneBlock(b)
	unconfirmed.Certificate = []Attestation{oneVote}
	if l.ApplyBlock(unconfirmed, now) == nil || l.Height() != 0 || l.Totals().Minted != 0 {
		t.Fatal("single voter finalized launch")
	}
	// Simulate an outage after one durable acceptance, before the proposer
	// could collect and broadcast the complete certificate.
	later := now.Add(48 * time.Hour)
	ballot, promises = prepare()
	var certificate []Attestation
	for _, v := range voters {
		vote, err := v.Accept(b, later, ballot, promises)
		must(err)
		certificate = append(certificate, vote)
	}
	b.Certificate = certificate
	changed := cloneBlock(b)
	changed.Launch = nil
	if b.Hash() == changed.Hash() || l.ApplyBlock(changed, later) == nil {
		t.Fatal("launch marker removed")
	}
	path := filepath.Join(t.TempDir(), "ledger.json")
	must(l.ApplyBlockAndSave(b, later, path))
	if _, err = LoadAt(path, cfg, now.Add(-time.Second)); err == nil {
		t.Fatal("future closure accepted on replay")
	}
	reopened, err := LoadAt(path, cfg, later.Add(time.Hour))
	must(err)
	for _, chain := range []*Ledger{l, reopened} {
		if closed, hours, next := chain.LaunchProgress(); !closed || hours != 8760 || next != 0 || chain.Totals().Minted != 0 {
			t.Fatal("closure changed balances or cutoff", closed, hours, next)
		}
		if _, err = chain.MakeLaunchBlock(launchproof.Page{}, later); err == nil {
			t.Fatal("reopened solo")
		}
		if err = chain.ApplyBlock(b, later); err == nil {
			t.Fatal("accepted second closure")
		}
		fake := launchproof.Page{Recipient: operators[0].Address(), Records: []launchproof.Record{{Hour: 1}}}
		if _, err = chain.MakeLaunchBlock(fake, later); err == nil {
			t.Fatal("accepted unsigned historical receipt")
		}
		past, err := chain.MakeBlock(b.Slot-1, nil, []HostWeight{{Address: operators[2].Address(), Bytes: 1024}})
		must(err)
		if chain.ValidateProposal(past, later) == nil {
			t.Fatal("double counted a historical proof slot")
		}
		current, err := chain.MakeBlock(b.Slot, nil, []HostWeight{{Address: operators[2].Address(), Bytes: 1024}})
		must(err)
		must(chain.ValidateProposal(current, later))
		welcome, err := chain.MakeWelcomeBlock(chain.NextWelcomeSlot(), operators[1].Address())
		must(err)
		must(chain.ValidateProposal(welcome, later))
	}
}

// Isolate supply and cursor arithmetic from cryptographic receipt verification.
// This does not inject a validator bypass or synthetic roots into the ledger.
func TestLaunchYearAccounting(t *testing.T) {
	address := testWallet(t).Address()
	state := State{Accounts: map[string]Account{address: {Accrued: 87}}, LaunchHours: 8760, LastPaidHour: 8761, ProofSlotSettled: true}
	payouts := map[string]Amount{}
	var expected Amount
	for start := uint64(0); start < state.LaunchHours; start += 32 {
		page := launchproof.Page{Recipient: address}
		for hour := start; hour < min(start+32, state.LaunchHours); hour++ {
			page.Records = append(page.Records, launchproof.Record{Hour: hour})
			expected += HourlyEmission(hour)
		}
		if err := state.creditLaunch(page, payouts); err != nil {
			t.Fatal(err)
		}
		if err := state.creditLaunch(page, payouts); err == nil {
			t.Fatal("paid a page twice")
		}
	}
	a := state.Accounts[address]
	if expected != EpochBudget(0)/10 || payouts[address] != expected || a.Balance != expected || state.Circulating != expected || state.Minted != expected || state.LaunchNext != 8760 {
		t.Fatal("wrong yearly amount", expected, state.Minted, payouts[address])
	}
	if !state.ProofSlotSettled || state.LastPaidHour != 8761 || a.Accrued != 87 || a.rounds != 0 || a.Contributed || a.Welcomed || state.WelcomeIssued != 0 || state.RewardedSlots != 0 {
		t.Fatal("launch credit changed elections, grants, or regular proof state")
	}
	bad := launchproof.Page{Recipient: address, Records: []launchproof.Record{{Hour: 8760}}}
	if err := state.creditLaunch(bad, payouts); err == nil {
		t.Fatal("paid the first ordinary hour")
	}
	state.LaunchHours += 10
	valid := launchproof.Page{Recipient: address, Records: []launchproof.Record{{Hour: 8761}, {Hour: 8764}}}
	atCap := cloneState(state)
	atCap.Minted = ProofBudget
	if err := atCap.creditLaunch(valid, payouts); err == nil {
		t.Fatal("exceeded proof budget")
	}
	if err := state.creditLaunch(valid, payouts); err != nil {
		t.Fatal(err)
	}
	if state.LaunchNext != 8765 || state.Minted != expected+HourlyEmission(8761)+HourlyEmission(8764) {
		t.Fatal("paid unproven gaps")
	}
	if err := state.creditLaunch(bad, payouts); err == nil {
		t.Fatal("reopened skipped historical hour")
	}
	t.Logf("8760 scheduled hourly credits = %s IBR", FormatAmount(expected))
}
