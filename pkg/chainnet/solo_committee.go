package chainnet

import (
	"bytes"
	"context"
	"errors"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/wallet"
)

// A single authenticated roster exchange supplies a bounded page from each
// signer. Each interval still needs a separate ordinary quorum certificate.
// After at most eight proposals release the coordinator for concurrent payments.
const soloBatch = 8

// Ignore a page from a different seat, unregistered wallet or stale branch.
// A report binds to its original certified ancestor, not necessarily today's
// tip. This lets later receipts survive earlier settlements and transfers.
func (s *Service) pendingSolo(members []member, latest uint64) []capacityReport {
	if !s.SharedCapacityEnabled() {
		return nil
	}
	cfg := s.Ledger.Config()
	first := s.Ledger.NextWelcomeSlot()
	var reports []capacityReport
	for _, m := range members {
		for _, r := range m.solo {
			if !r.Solo || r.Peer != m.id || r.Slot < first || r.Slot > latest || r.Slot >= cfg.TerminalSlots() {
				continue
			}
			i, ok := cfg.CommitteeIndex(r.Seat)
			if !ok || i != m.index || !r.valid(cfg, r.Slot, r.Parent) || !soloAnchorOK(s.Ledger, r) {
				continue
			}
			if len(reports) == 0 || r.Slot < reports[0].Slot {
				reports = reports[:0]
			}
			if len(reports) == 0 || r.Slot == reports[0].Slot {
				reports = append(reports, r)
			}
			break // each signer presents its oldest eligible slot first
		}
	}
	return reports
}

func (s *Service) hasUnsettledSolo(members []member, latest uint64) bool {
	for _, m := range members {
		if len(m.solo) > 0 {
			return len(s.pendingSolo(members, latest)) > 0
		}
	}
	return false
}

func (s *Service) soloCandidate(reports []capacityReport) (ledger.Block, error) {
	var zero ledger.Block
	cfg := s.Ledger.Config()
	if s.Engine == nil || s.committeeVoter() == nil || !s.SharedCapacityEnabled() || len(reports) == 0 || len(reports) > cfg.CommitteeSize() {
		return zero, errors.New("invalid solo reward proposal")
	}
	slot := reports[0].Slot
	latest, ok := rewards.LatestCompletedSlot(cfg, s.committeeClock())
	if !ok || slot > latest || slot >= cfg.TerminalSlots() || slot < s.Ledger.NextWelcomeSlot() {
		return zero, errors.New("solo interval is not available")
	}
	own := s.soloReport()
	if own != nil && own.Slot < slot {
		return zero, errors.New("earlier solo interval is pending")
	}
	needLocal := own != nil && own.Slot == slot
	seats, peers, hosts := map[uint16]bool{}, map[string]bool{}, map[string]bool{}
	weights := make([]ledger.HostWeight, 0, len(reports))
	for _, r := range reports {
		if !r.Solo || !r.valid(cfg, slot, r.Parent) || !soloAnchorOK(s.Ledger, r) {
			return zero, errors.New("invalid signed solo reward evidence")
		}
		i, _ := cfg.CommitteeIndex(r.Seat)
		address := wallet.AddressFromPublicKey(r.Host)
		if seats[i] || peers[r.Peer] || hosts[address] || !s.Ledger.WelcomeClaimed(address) {
			return zero, errors.New("duplicate or unregistered solo contributor")
		}
		local := bytes.Equal(r.Seat, s.committeeSigner.PublicKey())
		if local != (r.Peer == s.Node.ID()) || local && (address != s.wallet.Address() || !needLocal || !bytes.Equal(own.payload(), r.payload())) {
			return zero, errors.New("solo receipt does not match local journal")
		}
		if local {
			needLocal = false
		}
		seats[i], peers[r.Peer], hosts[address] = true, true, true
		weights = append(weights, ledger.HostWeight{Address: address, Bytes: r.Bytes})
	}
	if needLocal {
		return zero, errors.New("local contributor missing from solo round")
	}
	// No transfer, storage fee, activation or second emission may ride on
	// deferred evidence. MakeBlock sorts weights and uses the current tip.
	return s.Ledger.MakeBlock(slot, nil, weights)
}

func (s *Service) verifySoloProposal(p committeeProposal) error {
	b := p.Block
	if !p.Storage || p.Claim != nil || b.WelcomeAddress != "" || len(b.Transactions) != 0 || len(b.Certificate) != 0 || len(b.Signature) != 0 {
		return errors.New("unexpected operation in solo reward proposal")
	}
	expected, err := s.soloCandidate(p.Capacity)
	if err != nil {
		return err
	}
	if expected.Hash() != b.Hash() {
		return errors.New("solo reward differs from signed contributions")
	}
	return nil
}

// Called with coordinatorMu held. Stop on a prior ballot recovery or an
// interrupted broadcast; re-read the certified tip and journals next round.
func (s *Service) settleSoloBatch(ctx context.Context, members []member, latest uint64) error {
	for range soloBatch {
		if err := ctx.Err(); err != nil {
			return err
		}
		reports := s.pendingSolo(members, latest)
		if len(reports) == 0 {
			return nil
		}
		candidate, err := s.soloCandidate(reports)
		if err != nil {
			return err
		}
		final, err := s.proposeCommittee(ctx, committeeProposal{Block: candidate, Storage: true, Capacity: reports}, members)
		if err != nil {
			return err
		}
		if final.Hash() != candidate.Hash() {
			return nil
		}
	}
	return nil
}
