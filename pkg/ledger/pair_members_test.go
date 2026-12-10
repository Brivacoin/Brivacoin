package ledger

import (
	"crypto/ed25519"
	"slices"
	"sort"
	"testing"

	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

func TestPairQuorumAndWideSigners(t *testing.T) {
	var voters []ed25519.PrivateKey
	addr := func(k ed25519.PrivateKey) string { return wallet.AddressFromPublicKey(k.Public().(ed25519.PublicKey)) }
	for range 1000 {
		_, k, e := ed25519.GenerateKey(nil)
		if e != nil {
			t.Fatal(e)
		}
		voters = append(voters, k)
	}
	sort.Slice(voters, func(i, j int) bool { return addr(voters[i]) < addr(voters[j]) })
	c := Config{ChainID: policy.PublicBetaPrefix + "community-pair-v1-weight", EconomyVersion: policy.HourlyDualVersion, CommitteeAddresses: []string{addr(voters[0]), addr(voters[1])}}
	genesis := GenesisID(c)
	for _, tc := range []struct{ n, q int }{{2, 2}, {3, 2}, {5, 3}, {10, 6}, {100, 51}, {1000, 501}} {
		c.active = nil
		for _, k := range voters[:tc.n] {
			c.active = append(c.active, addr(k))
		}
		if c.Quorum() != tc.q || GenesisID(c) != genesis {
			t.Fatalf("size %d needs %d", tc.n, tc.q)
		}
		b := Block{ChainID: c.ChainID, PreviousHash: genesis, Height: 1}
		message := c.approvalMessage(b)
		for i := tc.n - tc.q; i < tc.n; i++ {
			k := voters[i]
			pk := k.Public().(ed25519.PublicKey)
			ix, ok := c.CommitteeIndex(pk)
			if !ok || int(ix) != i || c.BallotMember(c.ballotStride()+uint64(ix)) != ix {
				t.Fatal("truncated seat", i)
			}
			b.Approvals = append(b.Approvals, Attestation{PublicKey: pk, Member: ix, Signature: ed25519.Sign(k, message)})
		}
		if !c.CheckApprovals(b) {
			t.Fatal("honest majority rejected", tc)
		}
		// Commit at the last possible ballot seat with a majority that
		// includes indexes beyond 255, then remove one signature.
		l := &Ledger{cfg: c, state: State{active: c.active}}
		ballot := c.ballotStride() + uint64(tc.n-1)
		commit := committeeMessage(genesis, b, ballot)
		for _, a := range b.Approvals {
			v := voters[a.Member]
			b.Certificate = append(b.Certificate, Attestation{Member: a.Member, Ballot: ballot, PublicKey: a.PublicKey, Signature: ed25519.Sign(v, commit)})
		}
		if err := l.verifyBlockSignature(b); err != nil {
			t.Fatal("honest commit refused", tc, err)
		}
		b.Certificate = b.Certificate[1:]
		if err := l.verifyBlockSignature(b); err == nil {
			t.Fatal("short commit accepted", tc)
		}
		b.Certificate = nil
		b.Approvals[0] = b.Approvals[1]
		if c.CheckApprovals(b) {
			t.Fatal("duplicate counted", tc)
		}
		b.Approvals = b.Approvals[1:]
		if c.CheckApprovals(b) {
			t.Fatal("minority counted", tc)
		}
	}
	c.bannedSeats[999/64] |= 1 << (999 % 64)
	if _, ok := c.CommitteeIndex(voters[999].Public().(ed25519.PublicKey)); ok {
		t.Fatal("wide banned seat was accepted")
	}
	l, e := New(c)
	if e != nil || !slices.Equal(l.Config().ActiveAddresses(), c.CommitteeAddresses) {
		t.Fatal("untrusted roster replaced genesis", e)
	}
}

func TestPairRecentValidatorCannotBeReplacedByOneLostProbe(t *testing.T) {
	l := &Ledger{cfg: Config{ChainID: policy.PublicBetaPrefix + "community-pair-v1-eligibility"}, state: State{
		LastSlot: 500,
		active:   []string{"active", "absent", "banned"},
		Accounts: map[string]Account{
			"active": {rounds: 90, lastProof: 500 - validatorRecency},
			"absent": {rounds: 90, lastProof: 500 - validatorRecency - 1},
			"banned": {Banned: true, rounds: 90, lastProof: 499},
		},
	}}
	for address, want := range map[string]bool{"active": false, "absent": true, "banned": true, "unknown": false} {
		if l.ReplaceableValidator(address) != want {
			t.Fatalf("replaceable %s should be %t", address, want)
		}
	}
}
