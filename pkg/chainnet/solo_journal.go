package chainnet

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/wallet"
)

// A local, signed observation is a request for a future committee decision.
// It cannot change a balance, the supply, a ballot, or the certified tip.
// Bound both the number of observations and the volume rewritten per tick.
// Old observations never expire merely because the application was closed.
const soloPageSlots = 60
const maxSoloReceipts = 8640

type soloJournal struct {
	mu         sync.Mutex
	dir        string
	pending    []capacityReport
	projected  ledger.Amount
	trash      []uint64
	own, other uint64
}

func soloPage(dir string, page uint64) string {
	return filepath.Join(dir, fmt.Sprintf("%020d.json", page))
}

// Each receipt binds three indices into the append-only certified chain.
// This permits constant-time verification on a later tip. The two distinct
// activations must already have happened when this wallet went solo.
func soloAnchorOK(l *ledger.Ledger, r capacityReport) bool {
	if !r.Solo || r.WalletHeight == 0 || r.OtherHeight == 0 || r.OtherHeight == r.WalletHeight ||
		r.AnchorHeight < max(r.WalletHeight, r.OtherHeight) || len(r.Host) != 32 {
		return false
	}
	anchor, ok := l.BlockAt(r.AnchorHeight)
	if !ok || anchor.Hash() != r.Parent || anchor.Slot >= r.Slot {
		return false
	}
	own, ok := l.BlockAt(r.WalletHeight)
	if !ok || own.WelcomeAddress != wallet.AddressFromPublicKey(r.Host) {
		return false
	}
	other, ok := l.BlockAt(r.OtherHeight)
	return ok && other.WelcomeAddress != "" && other.WelcomeAddress != own.WelcomeAddress
}

// Cache the two immutable activation indices locally after the first lookup.
func setSoloAnchor(l *ledger.Ledger, r *capacityReport) bool {
	r.Solo = true
	t := l.Totals()
	r.Parent, r.AnchorHeight = t.Tip, t.Height
	if r.WalletHeight == 0 || r.OtherHeight == 0 {
		address := wallet.AddressFromPublicKey(r.Host)
		for h := uint64(1); h <= t.Height; h++ {
			b, ok := l.BlockAt(h)
			if !ok {
				return false
			}
			if b.WelcomeAddress == address {
				r.WalletHeight = h
			} else if b.WelcomeAddress != "" {
				r.OtherHeight = h
			}
			if r.WalletHeight != 0 && r.OtherHeight != 0 {
				break
			}
		}
	}
	return soloAnchorOK(l, *r)
}

func (s *Service) InitSoloJournal(path string) error {
	cfg := s.Ledger.Config()
	if path == "" || cfg.TestStarter == "" || !cfg.StorageChoice() || cfg.CommitteeSize() != 3 || s.committeeSigner == nil {
		return errors.New("solo observations require a three-seat test kit")
	}
	j := &s.solo
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.dir != "" {
		return errors.New("solo journal already initialized")
	}
	if err := localfs.PrivateDir(path); err != nil {
		return err
	}
	// Keep installations and wallet changes independent, including wallets
	// restored on a different signed test seat.
	identity := GenesisID(cfg) + "/" + s.Node.ID() + "/" + s.wallet.Address() + "/" + s.committeeSigner.Address()
	dir := filepath.Join(path, fmt.Sprintf("%x", sha256.Sum256([]byte(identity))))
	if err := localfs.PrivateDir(dir); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var pending []capacityReport
	var estimate ledger.Amount
	floor := s.Ledger.NextWelcomeSlot()
	for _, entry := range entries {
		name := entry.Name()
		if len(name) != 25 || name[20:] != ".json" {
			continue
		}
		page, err := strconv.ParseUint(name[:20], 10, 64)
		if err != nil || page > cfg.TerminalSlots()/soloPageSlots || entry.Type()&os.ModeSymlink != 0 {
			return errors.New("invalid solo journal page")
		}
		file := soloPage(dir, page)
		if page < floor/soloPageSlots {
			_ = os.Remove(file)
			continue
		}
		data, err := localfs.Read(file, 64<<10)
		if err != nil {
			return err
		}
		var reports []capacityReport
		if json.Unmarshal(data, &reports) != nil || len(reports) == 0 || len(reports) > soloPageSlots {
			return errors.New("invalid solo journal data")
		}
		for _, r := range reports {
			if r.Slot/soloPageSlots != page {
				return errors.New("solo slot in wrong page")
			}
			if r.Slot < floor {
				continue
			}
			if len(pending) >= maxSoloReceipts || len(pending) > 0 && pending[len(pending)-1].Slot >= r.Slot ||
				r.Slot >= cfg.TerminalSlots() || !r.Solo || r.Peer != s.Node.ID() ||
				!bytes.Equal(r.Host, s.wallet.PublicKey()) || !bytes.Equal(r.Seat, s.committeeSigner.PublicKey()) ||
				!r.valid(cfg, r.Slot, r.Parent) || !soloAnchorOK(s.Ledger, r) {
				return errors.New("invalid signed solo observation")
			}
			pending = append(pending, r)
			estimate += cfg.HourlyEmission(r.Slot)
		}
	}
	j.dir, j.pending, j.projected = dir, pending, estimate
	return nil
}

// The caller must hold j.mu. Only observations from slots the certified
// ledger can no longer settle are removed. Files are cleaned on the next
// write or restart, never on a UI refresh or an incoming request.
func (j *soloJournal) prune(l *ledger.Ledger) {
	if len(j.pending) == 0 {
		return
	}
	floor := l.NextWelcomeSlot()
	if j.pending[0].Slot >= floor {
		return
	}
	cfg := l.Config()
	for len(j.pending) > 0 && j.pending[0].Slot < floor {
		slot := j.pending[0].Slot
		j.projected -= cfg.HourlyEmission(slot)
		j.pending[0] = capacityReport{}
		j.pending = j.pending[1:]
		page := slot / soloPageSlots
		if len(j.pending) == 0 || j.pending[0].Slot/soloPageSlots != page {
			j.trash = append(j.trash, page)
		}
	}
}

// RecordSoloSlot is called locally after a successful internet reachability
// check. Do not fill gaps between checks or use an allocation from the UI.
func (s *Service) RecordSoloSlot() error {
	if !s.SharedCapacityEnabled() || s.Node.Peers() != 0 || !s.Ledger.WelcomeClaimed(s.wallet.Address()) {
		return nil
	}
	n := s.Node.LocalReservedBytes()
	if !eligibleCapacity(n) {
		return errors.New("solo reward needs an open eligible test vault")
	}
	return s.recordSoloMeasurement(n)
}

func (s *Service) recordSoloMeasurement(n uint64) error {
	j := &s.solo
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.dir == "" {
		return errors.New("solo journal not initialized")
	}
	j.prune(s.Ledger)
	for _, page := range j.trash {
		if err := os.Remove(soloPage(j.dir, page)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	j.trash = nil
	cfg := s.Ledger.Config()
	slot, ok := rewards.LatestCompletedSlot(cfg, s.committeeClock())
	if !ok || slot >= cfg.TerminalSlots() || slot < s.Ledger.NextWelcomeSlot() || cfg.HourlyEmission(slot) == 0 ||
		len(j.pending) > 0 && slot <= j.pending[len(j.pending)-1].Slot {
		return nil
	}
	if len(j.pending) >= maxSoloReceipts {
		return errors.New("solo journal full; reconnect another validator to settle pending rewards")
	}
	r := capacityReport{Host: s.wallet.PublicKey(), Seat: s.committeeSigner.PublicKey(), Genesis: GenesisID(cfg), Peer: s.Node.ID(), Slot: slot, Bytes: n, WalletHeight: j.own, OtherHeight: j.other}
	if !setSoloAnchor(s.Ledger, &r) {
		return nil
	}
	j.own, j.other = r.WalletHeight, r.OtherHeight
	b := r.payload()
	r.HostSig, r.SeatSig = s.wallet.Sign(b), s.committeeSigner.Sign(b)
	page := slot / soloPageSlots
	i := len(j.pending)
	for i > 0 && j.pending[i-1].Slot/soloPageSlots == page {
		i--
	}
	next := append(j.pending, r)
	data, err := json.Marshal(next[i:])
	if err != nil {
		return err
	}
	if s.Node.Peers() != 0 || s.Ledger.Tip() != r.Parent {
		return nil
	}
	if err = localfs.AtomicWrite(soloPage(j.dir, page), data); err != nil {
		return err
	}
	j.pending = next
	j.projected += cfg.HourlyEmission(slot)
	return nil
}

// SoloPending returns an upper estimate. Other observations from the same
// slot may share its emission, and an already settled slot always wins.
func (s *Service) SoloPending() (int, ledger.Amount) {
	j := &s.solo
	j.mu.Lock()
	defer j.mu.Unlock()
	j.prune(s.Ledger)
	return len(j.pending), j.projected
}

func (s *Service) soloReports(limit int) []capacityReport {
	if limit <= 0 {
		return nil
	}
	j := &s.solo
	j.mu.Lock()
	defer j.mu.Unlock()
	j.prune(s.Ledger)
	out := slices.Clone(j.pending[:min(limit, len(j.pending))])
	for i := range out {
		r := &out[i]
		r.Host, r.Seat = slices.Clone(r.Host), slices.Clone(r.Seat)
		r.HostSig, r.SeatSig = slices.Clone(r.HostSig), slices.Clone(r.SeatSig)
	}
	return out
}

func (s *Service) soloReport() *capacityReport {
	if page := s.soloReports(1); len(page) != 0 {
		return &page[0]
	}
	return nil
}
