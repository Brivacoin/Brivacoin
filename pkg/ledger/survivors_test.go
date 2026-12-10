package ledger

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// The network integration test builds a certified history. This fixture uses
// an isolated membership snapshot to exercise the clock and ballot boundaries.
func TestSurvivorProofs(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg, keys := pairRewardsFixture(t)
	l, err := New(cfg)
	must(err)
	keys = append(keys, testWallet(t), testWallet(t))
	sort.Slice(keys, func(i, j int) bool { return keys[i].Address() < keys[j].Address() })
	l.state.active = nil
	for _, w := range keys {
		l.state.active = append(l.state.active, w.Address())
	}
	parent := strings.Repeat("a", 64)
	l.state.Tip = parent
	l.state.Height = 1
	l.state.rotationHeight = 1
	start := time.Unix(10000, 0)
	end := start.Add(24 * time.Hour)
	r := Recovery{Members: l.state.active[:2], Custody: strings.Repeat("b", 64)}
	var proofs []RecoveryProof
	var voters []*Voter
	for _, w := range keys[:2] {
		dir := t.TempDir()
		v, err := OpenVoter(dir, l, w)
		must(err)
		observe := func(lost bool, now time.Time, want bool) {
			t.Helper()
			ready, err := v.ObserveOutage(parent, lost, now)
			must(err)
			if ready != want {
				t.Fatalf("unexpected readiness %t at %v", ready, now)
			}
		}
		observe(true, start.Add(-time.Hour), false)
		observe(false, start.Add(-time.Minute), false)
		observe(true, start, false)
		must(v.Close())
		v, err = OpenVoter(dir, l, w)
		must(err)
		observe(true, end.Add(-time.Second), false)
		if _, err = v.SignRecovery(parent, r, end.Add(-time.Second)); err == nil {
			t.Fatal("early signature")
		}
		observe(true, end, true)
		saved := v.last
		v.last.Height = l.state.Height + 1
		v.last.Accepted = 1024
		observe(true, end, false)
		if _, err = v.SignRecovery(parent, r, end); err == nil {
			t.Fatal("signed while promised value remains unresolved")
		}
		v.last = saved
		if _, err = v.SignRecovery("other", r, end); err == nil {
			t.Fatal("signed wrong parent")
		}
		if _, err = v.SignRecovery(parent, Recovery{Members: r.Members[:1], Custody: r.Custody}, end); err == nil {
			t.Fatal("one candidate")
		}
		p, err := v.SignRecovery(parent, r, end)
		must(err)
		proofs = append(proofs, p)
		must(v.Close())
		v, err = OpenVoter(dir, l, w)
		must(err)
		t.Cleanup(func() { _ = v.Close() })
		voters = append(voters, v)
		if !v.PendingRotation() {
			t.Fatal("lost recovery fence after restart")
		}
		if _, err = v.NextBallot(0); err == nil {
			t.Fatal("ordinary double vote allowed")
		}
		different := r
		different.Custody = strings.Repeat("d", 64)
		if _, err = v.SignRecovery(parent, different, end); err == nil {
			t.Fatal("double signature allowed")
		}
		p2, err := v.SignRecovery(parent, r, end.Add(time.Hour))
		must(err)
		if !bytes.Equal(p.End, p2.End) || p.Until != p2.Until {
			t.Fatal("changed decision after restart")
		}
	}
	t.Run("corrupt restart journal", func(t *testing.T) {
		dir := t.TempDir()
		journal := filepath.Join(dir, "committee-vote.json")
		corrupt := voters[0].last
		j := *corrupt.Outage
		corrupt.Outage = &j
		j.Observation.Since--
		data, err := json.Marshal(corrupt)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(journal, data, 0600); err != nil {
			t.Fatal(err)
		}
		if v, e := OpenVoter(dir, l, keys[0]); e == nil {
			v.Close()
			t.Fatal("accepted corrupt journal")
		}
	})
	r.Proofs = proofs
	b, err := l.MakeRecoveryBlock(parent, r, end)
	must(err)
	if l.ApplyBlock(b, end.Add(-time.Second)) == nil {
		t.Fatal("accepted future proof")
	}
	for name, edit := range map[string]func(*Block){
		"parent":  func(b *Block) { b.PreviousHash = strings.Repeat("d", 64) },
		"height":  func(b *Block) { b.Height++ },
		"chain":   func(b *Block) { b.ChainID += "other" },
		"slot":    func(b *Block) { b.Slot++ },
		"reward":  func(b *Block) { b.RewardIndex++ },
		"custody": func(b *Block) { b.Recovery.Custody = strings.Repeat("e", 64) },
		"one":     func(b *Block) { b.Recovery.Proofs = b.Recovery.Proofs[:1]; b.Recovery.Members = b.Recovery.Members[:1] },
		"duplicate": func(b *Block) {
			b.Recovery.Proofs[1] = b.Recovery.Proofs[0]
			b.Recovery.Members[1] = b.Recovery.Members[0]
		},
		"roster":    func(b *Block) { b.Recovery.Members[1] = keys[2].Address() },
		"start":     func(b *Block) { b.Recovery.Proofs[0].Start[3] ^= 1 },
		"end":       func(b *Block) { b.Recovery.Proofs[0].End[2] ^= 1 },
		"clock":     func(b *Block) { b.Recovery.Proofs[0].Since-- },
		"duration":  func(b *Block) { b.Recovery.Proofs[0].Until-- },
		"welcome":   func(b *Block) { b.WelcomeAddress = keys[0].Address() },
		"tx":        func(b *Block) { b.Transactions = []Transaction{{}} },
		"capacity":  func(b *Block) { b.VerifiedHosts = []HostWeight{{Address: keys[0].Address(), Bytes: MinimumPairBytes}} },
		"occupancy": func(b *Block) { b.OccupiedHosts = []HostWeight{{Address: keys[0].Address(), Bytes: 1}} },
		"rotation":  func(b *Block) { b.Rotation = &Rotation{} },
	} {
		t.Run(name, func(t *testing.T) {
			c := cloneBlock(b)
			edit(&c)
			if l.ApplyBlock(c, end) == nil {
				t.Fatal("invalid certificate accepted")
			}
		})
	}
	early := cloneBlock(b)
	p := &early.Recovery.Proofs[0]
	p.Until--
	p.End = keys[0].Sign(p.finish(r.decision()))
	if l.ApplyBlock(early, end) == nil {
		t.Fatal("valid signatures for insufficient duration")
	}
	original := l.cfg.GenesisTime
	l.cfg.GenesisTime++
	if l.ApplyBlock(b, end) == nil {
		t.Fatal("certificate replayed under new genesis")
	}
	l.cfg.GenesisTime = original
	if l.ValidateProposal(b, end) == nil {
		t.Fatal("recovery used in ordinary vote path")
	}
	l.state.recoveryTime = start.Unix() + 1
	if l.ApplyBlock(b, end) == nil {
		t.Fatal("overlapping recovery intervals")
	}
	l.state.recoveryTime = 0
	banned := l.state.Accounts[r.Members[0]]
	banned.Banned = true
	l.state.Accounts[r.Members[0]] = banned
	if l.ApplyBlock(b, end) == nil {
		t.Fatal("banned signer")
	}
	delete(l.state.Accounts, r.Members[0])
	must(l.ApplyBlock(b, end))
	if l.state.recoveryTime != end.Unix() {
		t.Fatal("recovery clock did not advance")
	}
	if l.ApplyBlock(b, end) == nil {
		t.Fatal("replayed certificate")
	}
	for _, v := range voters {
		if v.PendingRotation() {
			t.Fatal("did not release fence")
		}
		_, err = v.NextBallot(0)
		must(err)
	}
}
