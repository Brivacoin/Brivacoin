package ledger

import (
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

func pairRewardsFixture(t *testing.T) (Config, []*wallet.Wallet) {
	t.Helper()
	keys := []*wallet.Wallet{testWallet(t), testWallet(t)}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Address() < keys[j].Address() })
	return Config{ChainID: policy.PublicBetaPrefix + "community-pair-v1-rewards", EconomyVersion: policy.HourlyDualVersion, CommitteeAddresses: []string{keys[0].Address(), keys[1].Address()}}, keys
}

func TestPairCapacityHour(t *testing.T) {
	cfg, keys := pairRewardsFixture(t)
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	l, e := New(cfg)
	must(e)
	var hosts []HostWeight
	for _, v := range keys {
		hosts = append(hosts, HostWeight{v.Address(), MinimumPairBytes})
	}
	var occupied = []HostWeight{{hosts[1].Address, 52}}
	var idleExpected Amount
	var now time.Time
	for slot := range uint64(policy.PublicBetaSlotsPerHour) {
		now = time.Unix(int64(slot+1)*cfg.SlotSeconds(), 0)
		b, e := l.MakeCapacityBlock(slot, nil, hosts, occupied)
		must(e)
		if b.OccupiedHosts[0].Bytes != 52 {
			t.Fatal("occupied input mutated")
		}
		var cert, endorsements []Attestation
		for _, v := range keys {
			a, err := cfg.SignApproval(b, v)
			must(err)
			endorsements = append(endorsements, a)
			// Use the protocol ballot stride and real commit signatures.
			a.Ballot = cfg.ballotStride()
			a.Signature = v.Sign(committeeMessage(GenesisID(cfg), b, a.Ballot))
			cert = append(cert, a)
		}
		b.Approvals = endorsements
		b.Certificate = cert[:1]
		if slot == 0 && l.ApplyBlock(b, now) == nil {
			t.Fatal("one commit certified a payout")
		}
		b.Certificate = cert
		if slot == 0 {
			b.OccupiedHosts[0].Bytes++
			if l.ApplyBlock(b, now) == nil {
				t.Fatal("accepted tampered occupancy")
			}
			b.OccupiedHosts[0].Bytes--
		}
		must(l.ApplyBlock(b, now))
		if slot == 0 && l.ApplyBlock(b, now) == nil {
			t.Fatal("replayed payment")
		}
		b.OccupiedHosts[0].Bytes++
		// These equal reservations give the first (lexicographically smaller) idle host any odd atom.
		idleExpected += (cfg.HourlyEmission(slot)*30/100 + 1) / 2
		if slot+1 < policy.PublicBetaSlotsPerHour && (l.Balance(hosts[0].Address) != 0 || l.Snapshot().Minted != 0) {
			t.Fatalf("slot %d settled prematurely", slot)
		}
	}
	if l.Balance(hosts[0].Address) != idleExpected || l.Balance(hosts[1].Address) != HourlyEmission(0)-idleExpected || l.Snapshot().Minted != HourlyEmission(0) {
		t.Fatalf("expected %v idle of %v; got %v", idleExpected, HourlyEmission(0), l.Snapshot())
	}
	path := filepath.Join(t.TempDir(), "pair.json")
	must(l.Save(path))
	loaded, err := LoadAt(path, cfg, now)
	must(err)
	if loaded.Tip() != l.Tip() || loaded.Balance(hosts[0].Address) != idleExpected {
		t.Fatal("replay mismatch")
	}
	altered := cfg
	altered.GenesisTime += 3600
	if _, err := LoadAt(path, altered, now); err == nil {
		t.Fatal("accepted history from another genesis")
	}
}

func TestPairCapacityBounds(t *testing.T) {
	cfg, keys := pairRewardsFixture(t)
	l, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	a, b := keys[0].Address(), keys[1].Address()
	for _, tc := range []struct{ reserve, occupied []HostWeight }{
		{[]HostWeight{{a, MinimumPairBytes - 1}}, nil},
		{[]HostWeight{{a, MinimumPairBytes + 1}}, nil},
		{[]HostWeight{{a, MaximumPairBytes + 1_000_000_000}}, nil},
		{[]HostWeight{{a, MinimumPairBytes}}, []HostWeight{{b, 1}}},
		{[]HostWeight{{a, MinimumPairBytes}}, []HostWeight{{a, MinimumPairBytes + 1}}},
		{[]HostWeight{{a, MinimumPairBytes}}, []HostWeight{{a, 1}, {a, 1}}},
		{[]HostWeight{{a, MinimumPairBytes}, {a, MinimumPairBytes}}, nil},
		{nil, []HostWeight{{a, 1}}},
	} {
		if _, e := l.MakeCapacityBlock(0, nil, tc.reserve, tc.occupied); e == nil {
			t.Fatal("accepted", tc)
		}
	}
	b0, e := l.MakeCapacityBlock(0, nil, []HostWeight{{b, 3 * MinimumPairBytes}, {a, MinimumPairBytes}}, nil)
	if e != nil {
		t.Fatal(e)
	}
	s, err := b0.proofShares(1000)
	if err != nil || s[a] != 250 || s[b] != 750 {
		t.Fatalf("idle split %v, %v", s, err)
	}
	b0.OccupiedHosts = []HostWeight{{a, 2}, {b, 5}}
	s, err = b0.proofShares(1000)
	if err != nil || s[a] != 275 || s[b] != 725 {
		t.Fatalf("occupied split %v, %v", s, err)
	}
	b0.ChainID = policy.PublicBetaPrefix + "legacy"
	if b0.validateShape() == nil {
		t.Fatal("new occupancy escaped into legacy history")
	}
}

// Exercise all slots via production arithmetic, without keeping a giant fake
// blockchain. Signed transitions, persistence and rejection are tested above.
func TestPairCapacityYear(t *testing.T) {
	if os.Getenv("IBR_PAIR_YEAR") != "1" {
		t.Skip("set IBR_PAIR_YEAR=1 for accelerated arithmetic rehearsal")
	}
	cfg, keys := pairRewardsFixture(t)
	a, z := keys[0].Address(), keys[1].Address()
	b := Block{ChainID: cfg.ChainID, VerifiedHosts: []HostWeight{{a, MinimumPairBytes}, {z, MinimumPairBytes}}}
	const hours = uint64(365 * 24)
	var total Amount
	for h := range hours {
		b.OccupiedHosts = nil
		if h%2 == 1 {
			b.OccupiedHosts = []HostWeight{{z, 1_000_000}}
		}
		var sum, idle Amount
		for j := range uint64(policy.PublicBetaSlotsPerHour) {
			slot := h*policy.PublicBetaSlotsPerHour + j
			budget := cfg.HourlyEmission(slot)
			s, e := b.proofShares(budget)
			if e != nil || s[a] == 0 || s[z] == 0 || s[a]+s[z] != budget {
				t.Fatalf("slot %d: %v %v", slot, s, e)
			}
			sum += s[a] + s[z]
			idle += s[a]
		}
		if sum != HourlyEmission(h) || h%2 == 0 && idle*2 < sum || h%2 == 1 && idle*5 >= sum {
			t.Fatal("hour", h, sum, idle)
		}
		total += sum
	}
	if total != 374511429181798 || total > ProofBudget {
		t.Fatal("unexpected total", total)
	}
	t.Logf("%d hours, %d slots, %d atoms (%s IBR)", hours, hours*policy.PublicBetaSlotsPerHour, total, FormatAmount(total))
}

func TestPairPriceVoteNeeds100WalletsAndHalfTheWeight(t *testing.T) {
	cfg, _ := pairRewardsFixture(t)
	s := schedule(cfg)
	if s.minimumVoters != 100 {
		t.Fatalf("threshold = %d", s.minimumVoters)
	}
	var ids []string
	var votes []Transaction
	for range 201 {
		w := testWallet(t)
		ids = append(ids, w.Address())
		tx, e := NewPriceVote(cfg, w, initialStorageRate+1, s.first, 1)
		if e != nil || tx.Verify(cfg) != nil {
			t.Fatal("invalid signed vote", e)
		}
		votes = append(votes, tx)
	}
	for _, tc := range []struct {
		n, eligible int
		approve     bool
	}{{2, 2, false}, {99, 99, false}, {100, 100, true}, {100, 200, true}, {100, 201, false}} {
		p := priceState{Window: s.first, Weights: make(map[string]*big.Int), Votes: make(map[string]Amount)}
		for _, a := range ids[:tc.eligible] {
			p.Weights[a] = big.NewInt(1)
		}
		for _, tx := range votes[:tc.n] {
			if e := p.checkVote(tx); e != nil {
				t.Fatal("valid vote rejected", e)
			}
			p.Votes[tx.Sender()] = tx.VotePrice
			if p.checkVote(tx) == nil {
				t.Fatal("duplicate vote accepted")
			}
		}
		p.advance(s, s.first+s.duration, nil)
		if (p.Result == "Approved") != tc.approve || (p.rate() != initialStorageRate) != tc.approve {
			t.Fatalf("%+v -> %v", tc, p.Result)
		}
	}
}
