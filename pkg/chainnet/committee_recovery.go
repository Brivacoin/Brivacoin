package chainnet

import (
	"context"
	"errors"
	"slices"
	"sort"

	"brivacoin.local/ibr/pkg/rewards"
)

// A rotated committee majority must recover custody as well as certified
// balances. Only authenticated voters and eligible successors receive custody.
func (s *Service) SyncCommitteeLeases(ctx context.Context) error {
	if s.Engine == nil || !s.ActiveValidator() && (!s.Ledger.Config().Rotating() || s.wallet == nil || !s.Ledger.EligibleValidator(s.wallet.Address())) {
		return nil
	}
	if !s.leaseSyncMu.TryLock() {
		return nil
	}
	defer s.leaseSyncMu.Unlock()
	if s.leaseCursor == nil {
		s.leaseCursor = map[string]string{}
	}
	if s.Ledger.Config().Rotating() {
		return s.syncRotatingCustody(ctx)
	}
	organizer := s.bindIdentity(s.committeeSigner)
	var firstErr error
	for _, m := range s.committeeMembers(ctx) {
		if m.id == s.Node.ID() {
			continue
		}
		from := s.leaseCursor[m.id]
		r, err := s.call(ctx, m.id, request{Method: "committee-storage-heads", Organizer: &organizer, AfterLease: from})
		if err != nil || len(r.LeaseHeads) > rewards.LeasePage {
			continue
		}
		imported := 0
		for _, head := range r.LeaseHeads {
			if !canonicalID(head.ID) || head.ID <= from {
				return errors.New("invalid storage replication index")
			}
			from = head.ID
			if !s.Engine.NeedsLease(head) {
				continue
			}
			reply, e := s.call(ctx, m.id, request{Method: "committee-storage-lease", Organizer: &organizer, RepairLeaseID: head.ID})
			if e != nil || reply.LeaseEvidence == nil {
				continue
			}
			ev := *reply.LeaseEvidence
			if ev.Pending != nil && ev.Initial != nil && ev.Initial.ID == head.ID && ev.Pending.ContractID == head.ID {
				if _, ok := s.Ledger.ConfirmedTransaction(ev.Pending.ID()); !ok {
					ack := s.dispatch(ctx, request{Method: "register", Transaction: ev.Pending, Lease: ev.Initial})
					if ack.Accepted == ev.Pending.ID() {
						imported++
						continue
					}
				}
			}
			if e = s.Engine.RecoverConfirmedLease(head.ID, ev); e != nil && firstErr == nil {
				firstErr = e
			}
			imported++
			if imported >= 8 {
				break
			}
		}
		if len(r.LeaseHeads) == 0 || (len(r.LeaseHeads) < rewards.LeasePage && from == r.LeaseHeads[len(r.LeaseHeads)-1].ID) {
			from = ""
		}
		s.leaseCursor[m.id] = from
	}
	return firstErr
}

// The owner signs the primary manifest, but copy grants and cleanup history
// are committee decisions. Fetch their digest independently from each seat.
// Bound a pass by the shortest full page, so extra minority-only records
// cannot cause a real contract to disappear between two pages.
func (s *Service) syncRotatingCustody(ctx context.Context) error {
	cfg := s.Ledger.Config()
	signer := s.wallet
	if s.ActiveValidator() {
		signer = s.committeeSigner
	}
	organizer := s.bindIdentity(signer)
	const key = "rotating-custody"
	cursor := s.leaseCursor[key]
	requests := request{Method: "committee-storage-heads", Organizer: &organizer, AfterLease: cursor}
	members := s.committeeMembers(ctx)
	if len(members) < cfg.Quorum() {
		return nil
	}
	votes := map[rewards.LeaseHead][]member{}
	seen := map[uint16]bool{}
	last := ""
	for reply := range s.committeeFanout(ctx, members, requests) {
		heads := reply.answer.LeaseHeads
		if reply.err != nil || len(heads) > rewards.LeasePage || seen[reply.target.index] {
			continue
		}
		prev, valid := cursor, true
		for _, h := range heads {
			if !canonicalID(h.ID) || !canonicalID(h.Digest) || h.ID <= prev || h.Revoked && !h.Retired {
				valid = false
				break
			}
			prev = h.ID
		}
		if !valid {
			continue
		}
		seen[reply.target.index] = true
		if len(heads) == rewards.LeasePage && (last == "" || prev < last) {
			last = prev
		}
		for _, h := range heads {
			votes[h] = append(votes[h], reply.target)
		}
	}
	if len(seen) < cfg.Quorum() {
		return nil
	}
	var agreed []rewards.LeaseHead
	for h, peers := range votes {
		if len(peers) >= cfg.Quorum() && (last == "" || h.ID <= last) && s.Engine.NeedsLease(h) {
			agreed = append(agreed, h)
		}
	}
	sort.Slice(agreed, func(i, j int) bool { return agreed[i].ID < agreed[j].ID })
	var firstErr error
	for i, h := range agreed {
		if i == 8 {
			last = agreed[i-1].ID
			break
		}
		var failure error
		for _, m := range votes[h] {
			if m.id == s.Node.ID() {
				continue
			}
			reply, err := s.call(ctx, m.id, request{Method: "committee-storage-lease", Organizer: &organizer, RepairLeaseID: h.ID})
			if err != nil || reply.LeaseEvidence == nil {
				continue
			}
			if !slices.Equal(cfg.ActiveAddresses(), s.Ledger.Config().ActiveAddresses()) {
				return errors.New("validator set changed during custody transfer")
			}
			if !s.beginCustodyChange() {
				return errors.New("custody handover pending")
			}
			failure = s.Engine.RecoverCertifiedCustody(h, *reply.LeaseEvidence)
			s.endCustodyChange()
			if failure == nil {
				break
			}
		}
		if failure != nil && firstErr == nil {
			firstErr = failure
		}
	}
	s.leaseCursor[key] = last
	return firstErr
}
