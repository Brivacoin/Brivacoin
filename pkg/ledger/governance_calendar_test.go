package ledger

import (
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

// Run the standard hourly public schedule using injected validation times.
// No production clock override is needed. All five ledgers verify every block.
func TestFiveWalletPublicCalendarVoting(t *testing.T) {
	t.Run("standard hourly ledger", func(t *testing.T) {
		testCalendarVoting(t, "ibr-test-standard-calendar", "01:00:00Z", false)
	})
	t.Run("public v1 ten-second ledger", func(t *testing.T) {
		testCalendarVoting(t, "ibr-lab-public-v1-calendar", "00:00:10Z", false)
	})
	t.Run("public activation network", func(t *testing.T) {
		testCalendarVoting(t, policy.PublicBetaPrefix+"calendar", "00:00:10Z", true)
	})
}

func testCalendarVoting(t *testing.T, chainID, clock string, export bool) {
	t.Helper()
	f := newFixture(t)
	genesis := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	f.cfg.ChainID = chainID
	f.cfg.GenesisTime = genesis.Unix()
	voters := []*wallet.Wallet{f.host, f.other, f.bystander, testWallet(t), testWallet(t)}
	replicas := make([]*Ledger, len(voters))
	for i := range replicas {
		var err error
		replicas[i], err = New(f.cfg)
		if err != nil {
			t.Fatal(err)
		}
	}
	f.ledger = replicas[0]
	confirmedAt := func(slot uint64) time.Time {
		return time.Unix(genesis.Unix()+int64(slot+1)*f.cfg.SlotSeconds(), 0)
	}
	settle := func(slot uint64, txs []Transaction, weights []HostWeight) {
		t.Helper()
		b := f.block(t, slot, txs, weights)
		for i, replica := range replicas {
			if err := replica.ApplyBlock(b, confirmedAt(slot)); err != nil {
				t.Fatalf("replica %d slot %d: %v", i, slot, err)
			}
		}
	}
	hour := uint64(SecondsPerSlot / f.cfg.SlotSeconds())
	first := uint64(10 * 365 * 24) * hour
	end := first + 30*24*hour
	weights := make([]HostWeight, len(voters))
	for i, voter := range voters {
		weights[i] = HostWeight{Address: voter.Address(), Bytes: 1024}
		if i < 2 {
			weights[i].Bytes = 4096
		}
	}
	for slot := uint64(first - 24); slot < first; slot++ {
		settle(slot, nil, weights)
	}
	view := func() PriceGovernance { return f.ledger.PriceGovernance(voters[0].Address()) }
	locked := view()
	if locked.Status != "Locked" || locked.Eligible || locked.Accelerated || locked.WindowOpensAt != "2036-11-29T"+clock || locked.WindowClosesAt != "2036-12-29T"+clock {
		t.Fatalf("before year ten: %+v", locked)
	}
	block := f.block(t, first, nil, nil)
	if err := f.ledger.ApplyBlock(block, confirmedAt(first).Add(-time.Second)); err == nil || view() != locked {
		t.Fatal("unfinished opening slot changed vote state")
	}
	settle(first, nil, nil)
	open := view()
	if open.Status != "Open" || !open.Eligible || open.Voted || open.EligibleHosts != 5 || open.Voters != 0 || open.SecondsRemaining != 30*86400 {
		t.Fatalf("opening: %+v", open)
	}
	if f.ledger.PriceGovernance(f.validator.Address()).Eligible {
		t.Fatal("wallet without verified storage could vote")
	}
	var ballots []Transaction
	for i, voter := range voters {
		price := Amount(45_000_000)
		if i < 2 {
			price = 60_000_000
		}
		tx, err := NewPriceVote(f.cfg, voter, price, first, 1)
		if err != nil {
			t.Fatal(err)
		}
		ballots = append(ballots, tx)
	}
	settle(first+1, ballots[:3], nil)
	partial := view()
	if !partial.Voted || partial.Voters != 3 || partial.ParticipationBps != 8181 || partial.ProposedPrice != "0.60000000" {
		t.Fatalf("three confirmed ballots: %+v", partial)
	}
	settle(first+2, ballots[3:], nil)
	voted := view()
	if !voted.Voted || voted.Voters != 5 || voted.ParticipationBps != 10_000 || voted.ProposedPrice != "0.60000000" || voted.CurrentPrice != "0.50000000" {
		t.Fatalf("five confirmed ballots with unequal voting power: %+v", voted)
	}
	duplicate, err := NewPriceVote(f.cfg, voters[0], 60_000_000, first, 2)
	if err != nil {
		t.Fatal(err)
	}
	b := f.block(t, first+3, []Transaction{duplicate}, nil)
	if err := f.ledger.ApplyBlock(b, confirmedAt(first+3)); err == nil || view() != voted {
		t.Fatal("duplicate ballot changed the count")
	}
	b = f.block(t, end, []Transaction{duplicate}, nil)
	if err := f.ledger.ApplyBlock(b, confirmedAt(end)); err == nil || view() != voted {
		t.Fatal("closed-window ballot altered the price")
	}
	settle(end, nil, nil)
	closed := view()
	if closed.Status != "Locked" || closed.CurrentPrice != "0.60000000" || closed.PreviousPrice != "0.50000000" ||
		closed.PreviousVoters != 5 || closed.PreviousEligibleHosts != 5 || closed.PreviousProposedPrice != voted.ProposedPrice ||
		closed.PreviousWindowStartSlot != first || closed.PreviousParticipationBps != 10_000 || closed.Result != "Approved" ||
		closed.WindowOpensAt != "2041-11-28T"+clock || closed.WindowClosesAt != "2041-12-28T"+clock {
		t.Fatalf("closed vote: %+v", closed)
	}
	for i, replica := range replicas {
		quote, err := replica.MonthlyStoragePrice(1_000_000_000)
		if err != nil || quote != 600_000 || replica.PriceGovernance(voters[i].Address()) != closed {
			t.Fatalf("replica %d failed to apply the decision: quote %d, err %v", i, quote, err)
		}
	}
	path := filepath.Join(t.TempDir(), "ledger.json")
	if err := f.ledger.Save(path); err != nil {
		t.Fatal(err)
	}
	restored, err := LoadAt(path, f.cfg, confirmedAt(end))
	if err != nil {
		t.Fatal(err)
	}
	if restored.PriceGovernance(voters[0].Address()) != closed {
		t.Fatal("restart lost the closed-window result")
	}
	if path := os.Getenv("BRIVACOIN_VOTE_SNAPSHOTS"); path != "" && export {
		data, err := json.MarshalIndent(map[string]PriceGovernance{"locked": locked, "open": open, "partial": partial, "voted": voted, "closed": closed}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("confirmed UTC %s–%s, %d/%d voters, %d bps participating, %s to %s IBR, five replicas and restored ledger agree",
		locked.WindowOpensAt, locked.WindowClosesAt, closed.PreviousVoters, closed.PreviousEligibleHosts, closed.PreviousParticipationBps, closed.PreviousPrice, closed.CurrentPrice)
}

func TestPriceParticipationThresholdAndTiedVotingPower(t *testing.T) {
	s := votingSchedule{first: 12, period: 6, duration: 3}
	for _, tc := range []struct {
		name       string
		weights    map[string]uint64
		votes      map[string]Amount
		result     string
		current    Amount
		bps        uint64
	}{
		{"equal vote weights take lower median at exact quorum", map[string]uint64{"a": 2, "b": 2, "c": 4}, map[string]Amount{"a": 42_000_000, "b": 61_000_000}, "Approved", 42_000_000, 5000},
		{"insufficient participating weight", map[string]uint64{"a": 2, "b": 2, "c": 5}, map[string]Amount{"a": 42_000_000, "b": 61_000_000}, "Quorum not reached", initialStorageRate, 4444},
		{"one voter with most weight", map[string]uint64{"a": 9, "b": 1}, map[string]Amount{"a": 60_000_000}, "Quorum not reached", initialStorageRate, 9000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := priceState{Window: 12, Weights: make(map[string]*big.Int), Votes: tc.votes}
			for address, weight := range tc.weights {
				state.Weights[address] = new(big.Int).SetUint64(weight)
			}
			state.advance(s, 15, nil)
			if state.rate() != tc.current || state.Result != tc.result || state.PreviousParticipationBps != tc.bps ||
				state.PreviousVoters != len(tc.votes) || state.PreviousEligibleHosts != len(tc.weights) {
				t.Fatalf("closed vote: %+v", state)
			}
			state.advance(s, 23, nil)
			if state.LastClosed != 18 || state.PreviousVoters != 0 || state.PreviousProposedPrice != 0 || state.PreviousParticipationBps != 0 {
				t.Fatalf("missed window displayed old ballots: %+v", state)
			}
		})
	}
}

func TestPublicBetaWeightDoesNotWrapDuringLookback(t *testing.T) {
	cfg := Config{ChainID: "ibr-lab-public-v1-weight"}
	s := schedule(cfg)
	if !policy.IsPublicBeta(cfg.ChainID) || s.lookback != 30*86400/uint64(cfg.SlotSeconds()) {
		t.Fatal("wrong public beta lookback")
	}
	const rounds = 1 << 14
	hosts := []HostWeight{{Address: "a", Bytes: 1 << 60}, {Address: "b", Bytes: 1024}}
	blocks := make([]Block, rounds)
	for i := range blocks {
		blocks[i] = Block{Slot: s.first - rounds + uint64(i), VerifiedHosts: hosts}
	}
	p := priceState{Weights: eligibleWeights(blocks, s.first, s), Votes: map[string]Amount{"a": 60_000_000}}
	want := new(big.Int).Lsh(big.NewInt(1), 64)
	if got := p.Weights["a"]; got == nil || got.Cmp(want) != 0 {
		t.Fatalf("large historical power: got %v, want %v", got, want)
	}
	price, bps := p.tally()
	if price != 60_000_000 || bps != 9999 {
		t.Fatalf("wrapped large-wallet participation: %v, %d", price, bps)
	}
}
