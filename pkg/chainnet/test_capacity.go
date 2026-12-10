package chainnet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/storage"
	"brivacoin.local/ibr/pkg/wallet"
)

// Each witness signs a single parent, time slot and, on a pair network,
// the commitment to the independently checked host samples. The proposal
// carries one copy of that sample set across all reports.
type capacityReport struct {
	Set          *sampleSet          `json:"sample_set,omitempty"`
	SetHash      string              `json:"set_hash,omitempty"`
	Solo         bool                `json:"solo,omitempty"`
	AnchorHeight uint64              `json:"anchor_height,omitempty"`
	WalletHeight uint64              `json:"wallet_height,omitempty"`
	OtherHeight  uint64              `json:"other_height,omitempty"`
	Genesis      string              `json:"genesis"`
	Parent       string              `json:"parent"`
	Slot         uint64              `json:"slot"`
	Peer         string              `json:"peer"`
	Bytes        uint64              `json:"bytes"`
	Host         []byte              `json:"host"`
	Seat         []byte              `json:"seat"`
	Ready        []string            `json:"ready,omitempty"`
	External     []ledger.HostWeight `json:"external,omitempty"`
	HostSig      []byte              `json:"host_sig,omitempty"`
	SeatSig      []byte              `json:"seat_sig,omitempty"`
}

func (r capacityReport) payload() []byte {
	r.HostSig, r.SeatSig, r.Set = nil, nil, nil
	b, _ := json.Marshal(r)
	if r.Solo {
		return append([]byte("IBR/preview/solo-capacity/1\x00"), b...)
	}
	return append([]byte("IBR/preview/committee-capacity/1\x00"), b...)
}

func eligibleCapacity(n uint64) bool {
	return n >= 5_000_000_000 && n <= uint64(storage.MaxCapacity) && n%1_000_000_000 == 0
}

func (s *Service) SharedCapacityEnabled() bool {
	cfg := s.Ledger.Config()
	return cfg.TestStarter != "" && cfg.IsCommittee() && cfg.StorageChoice() && policy.IsPublicBeta(cfg.ChainID) && !s.Ledger.StarterOpen()
}

// The original private preview and public pair profile verify idle disk differently.
// Both profiles can stage encrypted shards before taking the payment nonce.
func (s *Service) UploadReservationsEnabled() bool {
	cfg := s.Ledger.Config()
	return (cfg.HourlyPayouts() && cfg.IsCommittee()) || s.SharedCapacityEnabled()
}

func (s *Service) capacityWindow(slot uint64, parent string) bool {
	cfg := s.Ledger.Config()
	latest, ok := rewards.LatestCompletedSlot(cfg, s.committeeClock())
	return ok && slot <= latest && latest-slot <= 1 && slot < cfg.TerminalSlots() && s.Ledger.Tip() == parent && s.UploadReservationsEnabled()
}

func (s *Service) reportCapacity(req request, remote string) response {
	cfg := s.Ledger.Config()
	if req.Organizer == nil || !req.Organizer.Verify(remote, GenesisID(cfg)) {
		return response{Error: "missing capacity organizer"}
	}
	if _, ok := cfg.CommitteeIndex(req.Organizer.PublicKey); !ok || !s.capacityWindow(req.CapacitySlot, req.ParentHash) {
		return response{Error: "capacity round is not current"}
	}
	n := s.Node.LocalReservedBytes()
	if cfg.HourlyPayouts() {
		// A witness gets no bytes for signing the report. Only challenged
		// ciphertext on a confirmed lease enters External, including its own.
		n = 0
	} else if !eligibleCapacity(n) || !s.Ledger.WelcomeClaimed(s.wallet.Address()) {
		return response{Error: "no eligible test vault"}
	}
	r := capacityReport{Genesis: GenesisID(cfg), Parent: req.ParentHash, Slot: req.CapacitySlot, Peer: s.Node.ID(), Bytes: n, Host: s.wallet.PublicKey(), Seat: s.committeeSigner.PublicKey()}
	if cfg.PairNetwork() {
		if req.SampleSet == nil || !bytes.Equal(req.SampleSet.Coordinator, req.Organizer.PublicKey) || !s.checkPairSamples(req.SampleSet, cfg, req.ParentHash, req.CapacitySlot) {
			return response{Error: "invalid host sample set"}
		}
		r.SetHash = req.SampleSet.commitment()
	} else if req.SampleSet != nil {
		return response{Error: "unexpected host samples"}
	}
	if s.Engine != nil {
		ready, external := s.Engine.ReadyCapacity(r.Slot)
		r.External = external
		for _, tx := range ready {
			r.Ready = append(r.Ready, tx.ID())
		}
	}
	b := r.payload()
	r.HostSig = s.wallet.Sign(b)
	r.SeatSig = s.committeeSigner.Sign(b)
	return response{Capacity: &r}
}

func (r capacityReport) valid(cfg ledger.Config, slot uint64, parent string) bool {
	if cfg.PairNetwork() {
		if !canonicalID(r.SetHash) {
			return false
		}
	} else if r.Set != nil || r.SetHash != "" {
		return false
	}
	allowed := eligibleCapacity(r.Bytes)
	if cfg.HourlyPayouts() {
		allowed = !r.Solo && r.Bytes == 0
	}
	if len(r.Host) != ed25519.PublicKeySize || len(r.Seat) != ed25519.PublicKeySize || !allowed || r.Genesis != GenesisID(cfg) || r.Parent != parent || r.Slot != slot || len(r.Peer) == 0 || len(r.Peer) > 128 {
		return false
	}
	if _, ok := cfg.CommitteeIndex(r.Seat); !ok {
		return false
	}
	if len(r.Ready) > rewards.MaxLeases || len(r.External) > ledger.MaxHostWeights || r.Solo && (len(r.Ready) > 0 || len(r.External) > 0) {
		return false
	}
	for i, id := range r.Ready {
		if !canonicalID(id) || i > 0 && id <= r.Ready[i-1] {
			return false
		}
	}
	for i, h := range r.External {
		if h.Bytes == 0 || h.Bytes > uint64(storage.MaxCapacity) || !wallet.ValidateAddress(h.Address) || i > 0 && h.Address <= r.External[i-1].Address {
			return false
		}
	}
	b := r.payload()
	return ed25519.Verify(r.Seat, b, r.SeatSig) && ed25519.Verify(r.Host, b, r.HostSig)
}

func (s *Service) collectCapacity(ctx context.Context, members []member, slot uint64, parent string) []capacityReport {
	if !s.capacityWindow(slot, parent) {
		return nil
	}
	org := s.bindIdentity(s.committeeSigner)
	poll, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cfg := s.Ledger.Config()
	var reports []capacityReport
	req := request{Method: "committee-capacity", CapacitySlot: slot, ParentHash: parent, Organizer: &org}
	var expected string
	if cfg.PairNetwork() {
		req.SampleSet = s.collectPairSamples(poll, slot, parent, org)
		expected = req.SampleSet.commitment()
	}
	for item := range s.committeeFanout(poll, members, req) {
		r := item.answer.Capacity
		if item.err != nil || r == nil || r.Solo || r.Set != nil || r.SetHash != expected || r.Peer != item.target.id || !r.valid(cfg, slot, parent) {
			continue
		}
		if index, ok := cfg.CommitteeIndex(r.Seat); ok && index == item.target.index {
			reports = append(reports, *r)
			if len(reports) == cfg.Quorum() {
				// Let other responsive vaults share this slot without waiting
				// for a stalled voter for the full request timeout.
				grace := time.AfterFunc(rewardGrace(cfg, s.committeeClock()), cancel)
				defer grace.Stop()
			}
		}
	}
	if len(reports) < cfg.Quorum() {
		return nil
	}
	if cfg.PairNetwork() {
		reports[0].Set = req.SampleSet
	}
	return reports
}

// The three-seat preview requires two votes. Pick one pair that can both
// reproduce the entire batch, in committee order independent of arrival time.
// A different subset for each transaction could leave no quorum for a block.
// The first responding seat in committee order is the usual coordinator.
func commonCapacity(cfg ledger.Config, reports []capacityReport, reserved map[string]uint64) ([]string, []ledger.HostWeight) {
	ordered := slices.Clone(reports)
	sort.Slice(ordered, func(i, j int) bool {
		a, _ := cfg.CommitteeIndex(ordered[i].Seat)
		b, _ := cfg.CommitteeIndex(ordered[j].Seat)
		return a < b
	})
	var selected []string
	var external []ledger.HostWeight
	first := ordered[0]
	have := make(map[string]uint64, len(first.External))
	for _, h := range first.External {
		if reserved[h.Address] == 0 {
			have[h.Address] = h.Bytes
		}
	}
	for _, other := range ordered[1:] {
		var ids []string
		var hosts []ledger.HostWeight
		for _, id := range other.Ready {
			if _, ok := slices.BinarySearch(first.Ready, id); ok {
				ids = append(ids, id)
			}
		}
		for _, h := range other.External {
			if have[h.Address] == h.Bytes || cfg.HourlyPayouts() && have[h.Address] > 0 {
				h.Bytes = min(h.Bytes, have[h.Address])
				hosts = append(hosts, h)
			}
		}
		if len(ids) > len(selected) || len(ids) == len(selected) && len(hosts) > len(external) {
			selected, external = ids, hosts
		}
	}
	return selected, external
}

// Capacity settlement has no remote proof I/O. Signed reports constrain the
// batch, but every voting validator still needs its own local evidence.
func (s *Service) storageCandidate(ctx context.Context, slot uint64, parent string, reports []capacityReport) (ledger.Block, error) {
	if len(reports) == 0 {
		if s.UploadReservationsEnabled() && slot < s.Ledger.Config().TerminalSlots() {
			return ledger.Block{}, errors.New("waiting for capacity reports")
		}
		return s.Engine.PrepareCommitteeStorage(ctx, slot)
	}
	cfg := s.Ledger.Config()
	var zero ledger.Block
	if len(reports) < cfg.Quorum() || len(reports) > cfg.CommitteeSize() || !s.capacityWindow(slot, parent) {
		return zero, errors.New("invalid test capacity round")
	}
	seats, peers := map[uint16]bool{}, map[string]bool{}
	totals := map[string]uint64{}
	var expected string
	if cfg.PairNetwork() {
		if !s.checkPairSamples(reports[0].Set, cfg, parent, slot) {
			return zero, errors.New("host responses missing or invalid")
		}
		expected = reports[0].Set.commitment()
	}
	for i, r := range reports {
		if r.SetHash != expected || (i > 0 && r.Set != nil) {
			return zero, errors.New("inconsistent reservation witnesses")
		}
		if r.Solo || !r.valid(cfg, slot, parent) {
			return zero, errors.New("invalid test capacity evidence")
		}
		address := wallet.AddressFromPublicKey(r.Host)
		member, _ := cfg.CommitteeIndex(r.Seat)
		if seats[member] || peers[r.Peer] || !cfg.HourlyPayouts() && (totals[address] != 0 || !s.Ledger.WelcomeClaimed(address)) {
			return zero, errors.New("duplicate or unregistered capacity contributor")
		}
		localSeat := wallet.AddressFromPublicKey(r.Seat) == s.committeeSigner.Address()
		if localSeat != (r.Peer == s.Node.ID()) || localSeat && (address != s.wallet.Address() || !cfg.HourlyPayouts() && r.Bytes != s.Node.LocalReservedBytes()) {
			return zero, errors.New("local test reservation changed")
		}
		seats[member], peers[r.Peer] = true, true
		if !cfg.HourlyPayouts() {
			totals[address] = r.Bytes
		}
	}
	if !cfg.HourlyPayouts() && eligibleCapacity(s.Node.LocalReservedBytes()) && s.Ledger.WelcomeClaimed(s.wallet.Address()) && !peers[s.Node.ID()] {
		return zero, errors.New("eligible local vault missing from round")
	}
	reserved := make([]string, 0, len(totals))
	for a := range totals {
		reserved = append(reserved, a)
	}
	s.Engine.NoteReservations(slot, reserved)
	var txs []ledger.Transaction
	var ids []string
	var space, extra []ledger.HostWeight
	if cfg.PairNetwork() {
		ids, space, extra = pairCapacity(cfg, reports)
	} else {
		ids, extra = commonCapacity(cfg, reports, totals)
	}
	if len(ids) > 0 || len(extra) > 0 {
		ready, verified := s.Engine.ReadyCapacity(slot)
		available := make(map[string]ledger.Transaction, len(ready))
		for _, tx := range ready {
			available[tx.ID()] = tx
		}
		for _, id := range ids {
			tx, ok := available[id]
			if !ok {
				return zero, errors.New("storage fee lacks local proof")
			}
			txs = append(txs, tx)
		}
		hosts := make(map[string]uint64, len(verified))
		for _, h := range verified {
			hosts[h.Address] = h.Bytes
		}
		for _, h := range extra {
			if hosts[h.Address] < h.Bytes {
				return zero, errors.New("storage reward lacks local proof")
			}
			totals[h.Address] = h.Bytes
		}
	}
	weights := make([]ledger.HostWeight, 0, len(totals))
	for a, n := range totals {
		weights = append(weights, ledger.HostWeight{Address: a, Bytes: n})
	}
	var b ledger.Block
	var err error
	if cfg.PairNetwork() {
		b, err = s.Ledger.MakeCapacityBlock(slot, txs, space, extra)
	} else {
		b, err = s.Ledger.MakeBlock(slot, txs, weights)
	}
	if err == nil && b.PreviousHash != parent {
		return zero, errors.New("capacity parent changed")
	}
	return b, err
}
