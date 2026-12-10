package chainnet

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/storage"
	"brivacoin.local/ibr/pkg/wallet"
)

func sampleConfig(t *testing.T) (ledger.Config, []*wallet.Wallet) {
	keys := []*wallet.Wallet{freshWallet(t), freshWallet(t)}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Address() < keys[j].Address() })
	return ledger.Config{ChainID: policy.PublicBetaPrefix + "community-pair-v1-sample", EconomyVersion: policy.HourlyDualVersion, GenesisTime: time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour).Unix(), CommitteeAddresses: []string{keys[0].Address(), keys[1].Address()}}, keys
}
func TestPairSampleBinding(t *testing.T) {
	cfg, keys := sampleConfig(t)
	host := freshWallet(t)
	set := sampleSet{Nonce: make([]byte, 32), Coordinator: keys[0].PublicKey()}
	p := vaultSample{Peer: "peer", Host: host.PublicKey(), Bytes: ledger.MinimumPairBytes, Digest: make([]byte, 32)}
	p.Signature = host.Sign(p.payload(set.challenge(GenesisID(cfg), "tip", p.Peer, 7)))
	set.Samples = []vaultSample{p}
	if !set.valid(cfg, "tip", 7) || set.valid(cfg, "tip", 8) || set.valid(cfg, "other", 7) {
		t.Fatal("wrong slot or parent binding")
	}
	set.Samples[0].Bytes += 1_000_000_000
	if set.valid(cfg, "tip", 7) {
		t.Fatal("accepted inflated capacity")
	}
	set.Samples[0] = p
	set.Samples = append(set.Samples, p)
	if set.valid(cfg, "tip", 7) {
		t.Fatal("duplicate counts")
	}
	set.Samples = set.Samples[:1]
	set.Nonce[1]++
	if set.valid(cfg, "tip", 7) {
		t.Fatal("changed challenge")
	}
	set.Nonce[1]--
	r := capacityReport{Set: &set, SetHash: set.commitment(), Genesis: GenesisID(cfg), Parent: "tip", Slot: 7, Peer: "peer", Host: host.PublicKey(), Seat: keys[0].PublicKey()}
	r.SeatSig = keys[0].Sign(r.payload())
	r.HostSig = host.Sign(r.payload())
	if !r.valid(cfg, 7, "tip") {
		t.Fatal("legitimate witness rejected")
	}
	r.SetHash = GenesisID(cfg)
	if r.valid(cfg, 7, "tip") {
		t.Fatal("tampered witness accepted")
	}
	if _, space, _ := pairCapacity(cfg, []capacityReport{r}); len(space) > 0 {
		t.Fatal("one witness sufficient")
	}
	if requestLane(request{Method: "committee-sample"}) != rewardRPC {
		t.Fatal("sample needs reward priority")
	}
}
func TestPairIdleVault10GB(t *testing.T) {
	if os.Getenv("BRIVACOIN_PAIR_10GB") != "1" {
		t.Skip("requires >=10 GB free on volume of >=20 GB")
	}
	testPairReservation(t, int64(ledger.MinimumPairBytes))
}
func TestPairSmallVaultDoesNotEarn(t *testing.T) { testPairReservation(t, storage.MinCapacity) }
func testPairReservation(t *testing.T, capacity int64) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	cfg, keys := sampleConfig(t)
	var clock atomic.Int64
	now := func() time.Time { return time.Unix(clock.Load(), 0) }
	slot := func(n int64) { clock.Store(cfg.GenesisTime + (n+1)*cfg.SlotSeconds()) }
	slot(358)
	var nodes []*Service
	vault, err := storage.Create(filepath.Join(t.TempDir(), "vault.dat"), capacity)
	must(err)
	t.Cleanup(func() { _ = vault.Close() })
	host := freshWallet(t)
	for i, w := range []*wallet.Wallet{keys[0], keys[1], host} {
		dir := t.TempDir()
		l, err := ledger.New(cfg)
		must(err)
		seed, err := w.DeriveKey("pair-check", nil)
		must(err)
		p := p2p.Config{Network: "ledger-rpc-tests", Identity: seed[:], AllowPrivate: true, Listen: []string{"/ip4/127.0.0.1/tcp/0"}}
		if i == 2 {
			p.Vault = vault
		}
		n, err := p2p.New(ctx, p)
		must(err)
		t.Cleanup(func() { _ = n.Close() })
		e, err := rewards.New(rewards.Config{Ledger: l, Signer: w, Verifier: n, Now: now, StatePath: filepath.Join(dir, "leases")})
		must(err)
		s, err := New(n, w, l, e, filepath.Join(dir, "ledger.json"))
		must(err)
		t.Cleanup(s.Close)
		s.committeeClock = now
		v, err := ledger.OpenVoter(dir, l, w)
		must(err)
		must(s.EnableCommittee(v, w))
		for _, other := range nodes {
			must(n.Connect(ctx, other.Node.Addresses()[0]))
		}
		nodes = append(nodes, s)
	}
	a := nodes[0]
	if capacity < int64(ledger.MinimumPairBytes) {
		must(a.SettleCommitteeStorage(ctx))
		if a.Ledger.Height() != 0 {
			t.Fatal("undersized host earned")
		}
		return
	}
	if n, _ := vault.SampleReservation([32]byte{}); n != uint64(capacity) || vault.Stats().Used != 0 {
		t.Fatal("idle allocation unavailable", n)
	}
	parent := a.Ledger.Tip()
	reports := a.collectCapacity(ctx, a.committeeRoster(ctx, true), 358, parent)
	if len(reports) != 2 || len(reports[0].Set.Samples) != 1 {
		t.Fatal("expected two witnesses and one host", len(reports))
	}
	if _, err := a.storageCandidate(ctx, 358, parent, reports[:1]); err == nil {
		t.Fatal("one signature counted")
	}
	bad := append([]capacityReport{}, reports...)
	bad[1] = bad[0]
	bad[1].Set = nil
	if _, err := a.storageCandidate(ctx, 358, parent, bad); err == nil {
		t.Fatal("same witness counted twice")
	}
	rounds := func(n int64) {
		slot(n)
		must(a.SettleCommitteeStorage(ctx))
		h := a.Ledger.Height()
		if h != uint64(n-357) {
			t.Fatal("missing committed proof", n, h)
		}
		b, ok := a.Ledger.BlockAt(h)
		if !ok || len(b.VerifiedHosts) != 1 || b.VerifiedHosts[0].Address != host.Address() || b.VerifiedHosts[0].Bytes != uint64(capacity) || len(b.OccupiedHosts) > 0 || len(b.Certificate) != 2 {
			t.Fatal("wrong credited host", h)
		}
		for _, s := range nodes[1:] {
			must(s.applyCertificate(b))
		}
	}
	rounds(358)
	if a.Ledger.Balance(host.Address()) != 0 {
		t.Fatal("credited before UTC close")
	}
	if _, err := a.storageCandidate(ctx, 358, parent, reports); err == nil {
		t.Fatal("stale parent accepted")
	}
	rounds(359)
	expected := cfg.HourlyEmission(358) + cfg.HourlyEmission(359)
	for _, s := range nodes {
		if s.Ledger.Balance(host.Address()) != expected {
			t.Fatal("wrong payment at UTC close", s.Ledger.Balance(host.Address()), expected)
		}
	}
	must(vault.Close())
	slot(360)
	must(a.SettleCommitteeStorage(ctx))
	if a.Ledger.Height() != 2 {
		t.Fatal("closed vault credited")
	}
	t.Log("10 GB allocated, zero hosted bytes, two validators, one ordinary host, verified hourly payment and no credit after close")
}

func TestPairSampleOccupancyMajority(t *testing.T) {
	cfg, _ := sampleConfig(t)
	for range 3 {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, freshWallet(t).Address())
	}
	sort.Strings(cfg.CommitteeAddresses)
	if cfg.Quorum() != 3 {
		t.Fatal("five active validators need three witnesses")
	}
	host := freshWallet(t)
	set := &sampleSet{Samples: []vaultSample{{Host: host.PublicKey(), Bytes: ledger.MinimumPairBytes}}}
	// The caller validates the signed set and each distinct report before
	// aggregation. The third largest value is supported by the majority.
	witness := func(n uint64) capacityReport {
		return capacityReport{Ready: []string{"ready"}, External: []ledger.HostWeight{{Address: host.Address(), Bytes: n}}}
	}
	reports := []capacityReport{witness(90), witness(60), witness(80), witness(20), {}}
	reports[0].Set = set
	if _, reserved, _ := pairCapacity(cfg, reports[:2]); len(reserved) > 0 {
		t.Fatal("two of five countersignatures paid space")
	}
	ids, reserved, occupied := pairCapacity(cfg, reports)
	if len(ids) != 1 || len(reserved) != 1 || reserved[0].Bytes != ledger.MinimumPairBytes || len(occupied) != 1 || occupied[0].Bytes != 60 {
		t.Fatal("wrong confirmed amounts", ids, reserved, occupied)
	}
	reports[2], reports[3] = capacityReport{}, capacityReport{}
	ids, reserved, occupied = pairCapacity(cfg, reports)
	if len(ids) != 0 || len(reserved) != 1 || len(occupied) != 0 {
		t.Fatal("two occupancy witnesses paid bonus", ids, reserved, occupied)
	}
}
