package chainnet

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

// Use genuine two-seat certificates and one unallocated local node. The
// desktop suite separately exercises the 5 GB container measurement.
func journalHarness(t *testing.T) (func() *Service, func(ledger.Block), *time.Time) {
	t.Helper()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().Truncate(time.Hour)
	seats := []*wallet.Wallet{freshWallet(t), freshWallet(t), freshWallet(t)}
	cfg := ledger.Config{ChainID: policy.PublicBetaPrefix + "solo-journal", GenesisTime: now.Add(-time.Hour).Unix(), EconomyVersion: ledger.DualEconomyVersion, TestStarter: seats[0].Address()}
	for _, w := range seats {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	sort.Strings(cfg.CommitteeAddresses)
	l, err := ledger.New(cfg)
	check(err)
	var voters []*ledger.Voter
	for _, w := range seats[:2] {
		v, err := ledger.OpenVoter(t.TempDir(), l, w)
		check(err)
		t.Cleanup(func() { _ = v.Close() })
		voters = append(voters, v)
	}
	commit := func(b ledger.Block) {
		t.Helper()
		ballot, err := voters[0].NextBallot(voters[0].Promised())
		check(err)
		var promises []ledger.Promise
		for _, v := range voters {
			p, _, err := v.Prepare(b.Height, b.PreviousHash, ballot)
			check(err)
			promises = append(promises, p)
		}
		var cert []ledger.Attestation
		for _, v := range voters {
			a, err := v.Accept(b, now, ballot, promises)
			check(err)
			cert = append(cert, a)
		}
		b.Certificate = cert
		check(l.ApplyBlock(b, now))
	}
	host := freshWallet(t)
	node := rpcNode(t, host, nil)
	newService := func() *Service {
		return &Service{Ledger: l, Node: node, wallet: host, committeeSigner: seats[1], committeeClock: func() time.Time { return now }}
	}
	for i, w := range []*wallet.Wallet{freshWallet(t), host} {
		b, err := l.MakeWelcomeBlock(l.NextWelcomeSlot(), w.Address())
		check(err)
		commit(b)
		if i == 0 && newService().SharedCapacityEnabled() {
			t.Fatal("solo collection started during bootstrap")
		}
	}
	return newService, commit, &now
}

func TestSoloJournalPagingAndRestart(t *testing.T) {
	newService, commit, now := journalHarness(t)
	dir := filepath.Join(t.TempDir(), "solo")
	open := func() *Service {
		t.Helper()
		s := newService()
		if err := s.InitSoloJournal(dir); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := open()
	cfg := s.Ledger.Config()
	before := s.Ledger.Totals()
	if err := s.RecordSoloSlot(); err == nil || s.soloReport() != nil {
		t.Fatal("unallocated node signed a capacity receipt")
	}
	const capacity = 5_000_000_000
	var expected ledger.Amount
	observe := func(slot uint64) {
		t.Helper()
		*now = time.Unix(cfg.GenesisTime+int64(slot+1)*cfg.SlotSeconds(), 0)
		for range 2 {
			if err := s.recordSoloMeasurement(capacity); err != nil {
				t.Fatal(err)
			}
		}
		expected += cfg.HourlyEmission(slot)
	}
	const first = 360
	for slot := uint64(first); slot < first+soloPageSlots; slot++ {
		observe(slot)
	}
	observe(460) // 40 missed intervals must not earn anything.
	if info, err := os.Stat(soloPage(s.solo.dir, first/soloPageSlots)); err != nil || info.Size() >= 64<<10 {
		t.Fatal("full page too large or missing", err)
	}
	*now = now.Add(7 * 24 * time.Hour)
	s = open()
	if count, estimated := s.SoloPending(); count != 61 || estimated != expected || s.Ledger.Totals() != before {
		t.Fatal("restart or duplicate changed pending or confirmed balance", count, estimated, expected)
	}
	if len(s.soloReports(4)) != 4 || len(s.soloReports(999)) != 61 || s.soloReports(0) != nil {
		t.Fatal("wrong ordered page size")
	}
	old := s.soloReport()
	if old == nil || old.Slot != first || !old.Solo || !old.valid(cfg, first, before.Tip) || !soloAnchorOK(s.Ledger, *old) {
		t.Fatal("invalid first signed observation")
	}
	old.HostSig[0] ^= 1
	restored := s.soloReport()
	if !restored.valid(cfg, first, before.Tip) {
		t.Fatal("RPC copy aliased local signatures")
	}
	for _, change := range []func(*capacityReport){
		func(r *capacityReport) { r.OtherHeight = r.WalletHeight },
		func(r *capacityReport) { r.AnchorHeight-- },
		func(r *capacityReport) { r.Parent = GenesisID(cfg) },
		func(r *capacityReport) { r.Slot = 0 },
		func(r *capacityReport) { r.Host = freshWallet(t).PublicKey() },
		func(r *capacityReport) { r.Solo = false },
	} {
		bad := *restored
		change(&bad)
		if soloAnchorOK(s.Ledger, bad) {
			t.Fatal("ineligible or missing certified anchor accepted")
		}
	}
	normal := *restored
	normal.Solo = false
	if normal.valid(cfg, normal.Slot, normal.Parent) {
		t.Fatal("signature reused across normal and solo rounds")
	}
	// A newer certified reward displaces the earlier local observations.
	settle := func(slot uint64) {
		t.Helper()
		b, err := s.Ledger.MakeBlock(slot, nil, []ledger.HostWeight{{Address: s.wallet.Address(), Bytes: capacity}})
		if err != nil {
			t.Fatal(err)
		}
		commit(b)
	}
	settle(397)
	for slot := uint64(first); slot <= 397; slot++ {
		expected -= cfg.HourlyEmission(slot)
	}
	if count, est := s.SoloPending(); count != 23 || est != expected {
		t.Fatal("did not prune settled records", count, est)
	}
	s = open()
	next := s.soloReport()
	if next == nil || next.Slot != 398 || !soloAnchorOK(s.Ledger, *next) || next.Parent == s.Ledger.Tip() {
		t.Fatal("unspent observation lost after advancing tip")
	}
	settle(419)
	s = open()
	if count, est := s.SoloPending(); count != 1 || est != cfg.HourlyEmission(460) || s.soloReport().Slot != 460 {
		t.Fatal("wrong cross-page restart", count, est)
	}
	settle(460)
	if count, est := s.SoloPending(); count != 0 || est != 0 || s.soloReport() != nil {
		t.Fatal("replayed a certified interval")
	}
	observe(461)
	s = open()
	if count, est := s.SoloPending(); count != 1 || est != cfg.HourlyEmission(461) {
		t.Fatal("could not reuse pruned page")
	}
}

func TestSoloJournalRejectsTampering(t *testing.T) {
	newService, _, _ := journalHarness(t)
	s := newService()
	dir := filepath.Join(t.TempDir(), "state")
	if err := s.InitSoloJournal(dir); err != nil {
		t.Fatal(err)
	}
	if err := s.recordSoloMeasurement(5_000_000_000); err != nil {
		t.Fatal(err)
	}
	r := s.soloReport()
	if r == nil {
		t.Fatal("missing observation")
	}
	path := soloPage(s.solo.dir, r.Slot/soloPageSlots)
	for _, modify := range []func(*capacityReport){
		func(r *capacityReport) { r.SeatSig[0] ^= 1 },
		func(r *capacityReport) { r.HostSig[0] ^= 1 },
		func(r *capacityReport) { r.Bytes += 1_000_000_000 },
		func(r *capacityReport) { r.Slot-- },
	} {
		r := s.soloReport()
		modify(r)
		b, err := json.Marshal([]capacityReport{*r})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		bad := newService()
		if err = bad.InitSoloJournal(dir); err == nil || bad.soloReport() != nil {
			t.Fatal("corrupted journal accepted")
		}
	}
}
