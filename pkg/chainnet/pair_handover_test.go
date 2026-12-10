package chainnet

import (
	"context"
	"path/filepath"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/launchproof"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/wallet"
)

// Seven separate libp2p hosts, each with its own durable voting journal.
// Time and attested storage weights are fixtures. The signed evidence,
// rotation requests, actual votes and restart verification use production code.
func TestPairFounderExitAndGrowth(t *testing.T) { testPairHandover(t, false) }
func TestPairRecoverTwoOfFive(t *testing.T)     { testPairHandover(t, true) }
func testPairHandover(t *testing.T, recoverTwo bool) {
	var clock atomic.Int64
	age := 4 * time.Hour
	if recoverTwo {
		age = 32 * time.Hour
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	cfg := ledger.Config{ChainID: policy.PublicBetaPrefix + "community-pair-v1-s0-1234567890abcdef12345678", GenesisTime: time.Now().UTC().Truncate(time.Hour).Add(-age).Unix(), EconomyVersion: policy.HourlyDualVersion}
	var participants []*Service
	var keys []*wallet.Wallet
	for range 7 {
		keys = append(keys, freshWallet(t))
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Address() < keys[j].Address() })
	for _, w := range keys[:2] {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	genesis := ledger.GenesisID(cfg)
	for _, w := range keys {
		dir := t.TempDir()
		l, e := ledger.New(cfg)
		must(e)
		n := rpcNode(t, w, nil)
		engine, e := rewards.New(rewards.Config{Ledger: l, Signer: w, Verifier: n, StatePath: filepath.Join(dir, "leases")})
		must(e)
		s, e := New(n, w, l, engine, filepath.Join(dir, "ledger.json"))
		must(e)
		t.Cleanup(s.Close)
		if recoverTwo {
			s.committeeClock = func() time.Time {
				if stamp := clock.Load(); stamp != 0 {
					return time.Unix(stamp, 0)
				}
				return time.Now()
			}
		}
		v, e := ledger.OpenVoter(dir, l, w)
		must(e)
		must(s.EnableCommittee(v, w))
		for _, other := range participants {
			must(n.Connect(ctx, other.Node.Addresses()[0]))
		}
		participants = append(participants, s)
	}
	active := func() []*Service {
		var out []*Service
		for _, s := range participants {
			if s.ActiveValidator() {
				out = append(out, s)
			}
		}
		return out
	}
	stopFirst := func() {
		a := participants[0]
		a.Close()
		must(a.Node.Close())
		participants = participants[1:]
	}
	certify := func(b ledger.Block, now time.Time) {
		t.Helper()
		voters := active()
		l := voters[0].Ledger
		quorum := l.Config().Quorum()
		voters = voters[:quorum]
		ballot, e := voters[0].committeeVoter().NextBallot(0)
		must(e)
		var ps []ledger.Promise
		var endorsements []ledger.Attestation
		for _, s := range voters {
			a, e := l.Config().SignApproval(b, s.wallet)
			must(e)
			endorsements = append(endorsements, a)
			p, _, e := s.committeeVoter().Prepare(b.Height, b.PreviousHash, ballot)
			must(e)
			ps = append(ps, p)
		}
		b.Approvals = endorsements[:quorum-1]
		if _, e := voters[0].committeeVoter().Accept(b, now, ballot, ps); e == nil {
			t.Fatal("short approval quorum")
		}
		b.Approvals = endorsements
		var cert []ledger.Attestation
		for _, s := range voters {
			a, e := s.committeeVoter().Accept(b, now, ballot, ps)
			must(e)
			cert = append(cert, a)
		}
		b.Certificate = cert[:quorum-1]
		if e := l.ApplyBlock(b, time.Now()); e == nil {
			t.Fatal("short commit quorum")
		}
		b.Certificate = cert
		for _, s := range participants {
			must(s.applyCertificate(b))
		}
	}
	round := func(slot uint64, hosts []*Service) {
		t.Helper()
		l := active()[0].Ledger
		var weights []ledger.HostWeight
		for _, h := range hosts {
			weights = append(weights, ledger.HostWeight{Address: h.wallet.Address(), Bytes: ledger.MinimumPairBytes})
		}
		b, e := l.MakeCapacityBlock(slot, nil, weights, nil)
		must(e)
		certify(b, time.Now())
	}
	start := time.Unix(cfg.GenesisTime+cfg.SlotSeconds(), 0)
	first, e := participants[0].Ledger.MakeLaunchBlock(launchproof.Page{}, start)
	must(e)
	certify(first, start)
	for _, s := range participants {
		must(s.RequestWelcome(ctx, ""))
	}
	for slot := uint64(0); slot < 60; slot++ {
		round(slot, participants[2:5])
	}
	must(participants[0].RotateValidators(ctx))
	if len(active()) != 2 {
		t.Fatal("admitted before required proof span")
	}
	round(360, participants[2:])
	must(participants[0].RotateValidators(ctx))
	if len(active()) != 3 || participants[0].ActiveValidator() || participants[1].ActiveValidator() {
		t.Fatal("founder handover failed", len(active()))
	}
	stopFirst()
	stopFirst()
	for slot := uint64(361); slot < 420; slot++ {
		round(slot, participants)
	}
	round(720, participants)
	must(active()[0].RotateValidators(ctx))
	if len(active()) != 5 || active()[0].Ledger.Config().Quorum() != 3 {
		t.Fatal("committee did not expand to five", len(active()))
	}
	stopFirst()
	stopFirst()
	round(721, participants)
	expectedSeats := 5
	if recoverTwo {
		expectedSeats = 2
		lagging := participants[0]
		stopFirst()
		a, b := participants[0], participants[1]
		parent := a.Ledger.Tip()
		before := a.Ledger.Snapshot()
		begin := time.Now().Add(-25 * time.Hour).Unix()
		for _, second := range []int64{0, ledger.RecoveryDelaySeconds - 1, ledger.RecoveryDelaySeconds} {
			clock.Store(begin + second)
			must(b.RecoverValidators(ctx))
			must(a.RecoverValidators(ctx))
			if second < ledger.RecoveryDelaySeconds && (parent != a.Ledger.Tip() || parent != b.Ledger.Tip()) {
				t.Fatal("premature recovery")
			}
		}
		clock.Store(0)
		after := a.Ledger.Snapshot()
		if after.Tip == parent || b.Ledger.Tip() != after.Tip || after.Height != before.Height+1 || after.Minted != before.Minted || after.LastSlot != before.LastSlot || a.Ledger.Config().CommitteeSize() != 2 || b.Ledger.Config().CommitteeSize() != 2 {
			t.Fatal("membership-only recovery failed", after.Height, before.Height, a.Ledger.Config().CommitteeSize(), b.Ledger.Config().CommitteeSize())
		}
		recovery, ok := a.Ledger.BlockAt(after.Height)
		if !ok || recovery.Recovery == nil {
			t.Fatal("missing recovery block")
		}
		must(lagging.Ledger.ApplyBlock(recovery, time.Now()))
		if lagging.Ledger.Tip() != after.Tip || lagging.Ledger.Config().CommitteeSize() != 2 {
			t.Fatal("failed to catch up after losing quorum")
		}
	}
	w := freshWallet(t)
	tx, e := ledger.NewTransfer(participants[0].Ledger.Config(), participants[0].wallet, w.Address(), 1, 1)
	must(e)
	_, e = participants[0].Submit(ctx, "", tx)
	must(e)
	for _, s := range participants {
		if s.Ledger.Tip() != participants[0].Ledger.Tip() || ledger.GenesisID(s.Ledger.Config()) != genesis || s.Ledger.Balance(w.Address()) != 1 {
			t.Fatal("divergent state")
		}
		replay, e := ledger.Load(s.LedgerPath, cfg)
		must(e)
		if replay.Tip() != s.Ledger.Tip() || replay.Config().CommitteeSize() != expectedSeats || ledger.GenesisID(replay.Config()) != genesis {
			t.Fatal("failed persisted authority replay")
		}
	}
}
