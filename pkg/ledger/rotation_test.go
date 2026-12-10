package ledger

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

// Exercise live journals across a 3→4 handover and a one-seat replacement.
// Votes, signed commitments, wallet activations, evidence endorsements and
// persisted blocks are real. Only the verified storage rounds are fixtures.
func TestCertifiedRotationPreservesGenesisAndVotes(t *testing.T) {
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	cfg := Config{ChainID: policy.PublicBetaPrefix + "community-open-handover", EconomyVersion: policy.HourlyDualVersion}
	now := time.Unix(36_000, 0)
	var users []*wallet.Wallet
	for range 9 {
		users = append(users, testWallet(t))
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Address() < users[j].Address() })
	founders := users[:3]
	for _, w := range founders {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	genesis := GenesisID(cfg)
	l, e := New(cfg)
	must(e)
	voters := map[*wallet.Wallet]*Voter{}
	dirs := map[*wallet.Wallet]string{}
	for _, w := range users {
		dirs[w] = t.TempDir()
		voters[w], e = OpenVoter(dirs[w], l, w)
		must(e)
	}
	defer func() {
		for _, v := range voters {
			if v != nil {
				v.Close()
			}
		}
	}()
	if _, e = voters[users[3]].NextBallot(0); e == nil {
		t.Fatal("ordinary wallet could vote before handover")
	}
	var floor uint64
	certify := func(b Block, committee []*wallet.Wallet) Block {
		t.Helper()
		ballot, err := voters[committee[0]].NextBallot(floor)
		must(err)
		floor = ballot
		var ps []Promise
		var approvals []Attestation
		for _, w := range committee {
			p, _, err := voters[w].Prepare(b.Height, b.PreviousHash, ballot)
			must(err)
			ps = append(ps, p)
			a, err := l.Config().SignApproval(b, w)
			must(err)
			approvals = append(approvals, a)
		}
		if _, err := voters[committee[0]].Accept(b, now, ballot, ps); err == nil {
			t.Fatal("accepted missing evidence quorum")
		}
		b.Approvals = approvals
		var cert []Attestation
		for _, w := range committee {
			a, err := voters[w].Accept(b, now, ballot, ps)
			must(err)
			cert = append(cert, a)
		}
		b.Certificate = cert
		return b
	}
	add := func(b Block, committee []*wallet.Wallet) { t.Helper(); must(l.ApplyBlock(certify(b, committee), now)) }
	for _, w := range users {
		b, err := l.MakeWelcomeBlock(l.NextWelcomeSlot(), w.Address())
		must(err)
		add(b, founders[:2])
	}
	if l.EligibleValidator(users[3].Address()) {
		t.Fatal("welcomed wallet alone eligible")
	}
	var weights []HostWeight
	for i, w := range users {
		weight := uint64(minimumValidatorBytes)
		if i == 8 {
			weight--
		}
		weights = append(weights, HostWeight{w.Address(), weight})
	}
	round := func(slot uint64, committee []*wallet.Wallet) {
		t.Helper()
		b, err := l.MakeBlock(slot, nil, weights)
		must(err)
		add(b, committee)
	}
	for i := range uint64(60) {
		round(i, founders[:2])
	}
	if l.EligibleValidator(users[3].Address()) || l.RotationReady() {
		t.Fatal("compressed storage history sufficient")
	}
	round(360, founders[:2])
	if l.EligibleValidator(founders[0].Address()) || l.EligibleValidator(users[8].Address()) || !l.EligibleValidator(users[3].Address()) || !l.RotationReady() {
		t.Fatal("wrong eligibility")
	}
	if r, s, recent := l.ValidatorProgress(users[3].Address()); r != 61 || s != 360 || !recent {
		t.Fatal(r, s, recent)
	}
	candidate := func(w *wallet.Wallet) Candidate {
		pub, err := libcrypto.UnmarshalEd25519PublicKey(w.PublicKey())
		must(err)
		id, err := peer.IDFromPublicKey(pub)
		must(err)
		return NewCandidate(w, l.Config(), l.Tip(), id.String(), strings.Repeat("a", 64))
	}
	r := Rotation{}
	for _, w := range users[3:7] {
		r.Candidates = append(r.Candidates, candidate(w))
	}
	if _, err := l.MakeRotationBlock(Rotation{Candidates: r.Candidates[:3]}); err == nil {
		t.Fatal("undersized inaugural handoff")
	}
	duplicate := r.clone()
	duplicate.Candidates[1] = duplicate.Candidates[0]
	if _, err := l.MakeRotationBlock(*duplicate); err == nil {
		t.Fatal("duplicate authority")
	}
	b, err := l.MakeRotationBlock(r)
	must(err)
	r.Candidates[0].Signature[0] ^= 1
	if b.Rotation.Candidates[0].Signature[0] == r.Candidates[0].Signature[0] {
		t.Fatal("aliased consent")
	}
	mixed := cloneBlock(b)
	mixed.VerifiedHosts = weights
	if l.ValidateProposal(mixed, now) == nil {
		t.Fatal("mixed rotation and proof")
	}
	handover := certify(b, founders[:2])
	if !voters[founders[0]].PendingRotation() || voters[founders[2]].PendingRotation() {
		t.Fatal("rotation fence does not reflect local acceptance")
	}
	must(voters[founders[0]].Close())
	voters[founders[0]], err = OpenVoter(dirs[founders[0]], l, founders[0])
	must(err)
	if !voters[founders[0]].PendingRotation() {
		t.Fatal("restart lost accepted rotation fence")
	}
	changed := cloneBlock(handover)
	changed.Rotation.Candidates[0].Custody = strings.Repeat("b", 64)
	if changed.Hash() == handover.Hash() || l.ApplyBlock(changed, now) == nil {
		t.Fatal("changed custody")
	}
	changed = cloneBlock(handover)
	changed.Approvals = changed.Approvals[:1]
	if l.ApplyBlock(changed, now) == nil {
		t.Fatal("short approval quorum")
	}
	changed = cloneBlock(handover)
	changed.Certificate = changed.Certificate[:1]
	if l.ApplyBlock(changed, now) == nil {
		t.Fatal("short commit quorum")
	}
	before := l.Snapshot()
	must(l.ApplyBlock(handover, now))
	if voters[founders[0]].PendingRotation() {
		t.Fatal("applied handover still fences local custody")
	}
	after := l.Snapshot()
	if before.LastSlot != after.LastSlot || before.ProofSlotSettled != after.ProofSlotSettled || before.Minted != after.Minted || before.RewardedSlots != after.RewardedSlots {
		t.Fatal("handover changed settlement")
	}
	if _, err := voters[founders[0]].NextBallot(0); err == nil {
		t.Fatal("removed signer could vote")
	}
	if _, ok := l.Config().CommitteeIndex(founders[1].PublicKey()); ok {
		t.Fatal("founder still active")
	}
	if l.Config().CommitteeSize() != 4 || l.Config().Quorum() != 3 || l.RotationReady() || GenesisID(l.Config()) != genesis {
		t.Fatal("wrong handover result")
	}
	orig, err := json.Marshal(cfg)
	must(err)
	live, err := json.Marshal(l.Config())
	must(err)
	if string(orig) != string(live) {
		t.Fatal("runtime authority changed genesis data")
	}
	fresh, err := New(l.Config())
	must(err)
	if fresh.Config().CommitteeSize() != 3 {
		t.Fatal("trusted post-rotation configuration without history")
	}
	tx, err := NewTransfer(l.Config(), users[4], users[7].Address(), 1, 1)
	must(err)
	transfer, err := l.MakeBlock(361, []Transaction{tx}, nil)
	must(err)
	active := users[3:6]
	add(transfer, active)
	if l.Nonce(users[4].Address()) != 1 {
		t.Fatal("new committee failed payment")
	}
	premature := Rotation{Remove: users[3].Address(), Candidates: []Candidate{candidate(users[7])}}
	if _, err = l.MakeRotationBlock(premature); err == nil {
		t.Fatal("early replacement")
	}
	advance, err := l.MakeBlock(719, nil, nil)
	must(err)
	add(advance, active)
	if l.EligibleValidator(users[7].Address()) {
		t.Fatal("stale proof remained eligible")
	}
	round(720, active)
	if _, err = l.MakeRotationBlock(premature); err == nil {
		t.Fatal("replayed old consent")
	}
	change := Rotation{Remove: users[3].Address(), Candidates: []Candidate{candidate(users[7])}}
	newSeat, err := l.MakeRotationBlock(change)
	must(err)
	add(newSeat, active)
	if _, err = voters[users[3]].NextBallot(0); err == nil {
		t.Fatal("retired rotating signer remained authorized")
	}
	path := filepath.Join(t.TempDir(), "ledger.json")
	must(l.Save(path))
	replayed, err := LoadAt(path, l.Config(), now)
	must(err)
	if !slices.Equal(l.Config().ActiveAddresses(), replayed.Config().ActiveAddresses()) || replayed.Tip() != l.Tip() || GenesisID(replayed.Config()) != genesis {
		t.Fatal("lost authority across restart")
	}
	if original := replayed.configAtParentLocked(handover.Height); original.CommitteeSize() != 3 || !slices.Equal(original.ActiveAddresses(), cfg.CommitteeAddresses) {
		t.Fatal("historical founder quorum not preserved")
	}
	super := replayed.configAtParentLocked(handover.Height + 1)
	if _, yes := super.CommitteeIndex(users[3].PublicKey()); !yes || super.CommitteeSize() != 4 {
		t.Fatal("historical replacement missing")
	}
	if _, yes := replayed.configAtParentLocked(newSeat.Height + 1).CommitteeIndex(users[3].PublicKey()); yes {
		t.Fatal("historical signer remained active beyond replacement")
	}
	l = replayed
	for _, w := range users {
		must(voters[w].Close())
		voters[w], err = OpenVoter(dirs[w], l, w)
		must(err)
	}
	round(721, users[5:8])
	if _, ok := l.Config().CommitteeIndex(users[3].PublicKey()); ok {
		t.Fatal("removed signer reappeared")
	}
	if _, ok := l.Config().CommitteeIndex(users[7].PublicKey()); !ok {
		t.Fatal("new seat not active")
	}
}
