package rewards

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"slices"
	"sort"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/wallet"
)

type LeaseRevocation struct {
	Key       []byte `json:"key"`
	Signature []byte `json:"signature"`
}

func revokeBytes(cfg ledger.Config, id string) []byte {
	return []byte("IBR/storage/revoke/v1\x00" + ledger.GenesisID(cfg) + "\x00" + id)
}
func SignLeaseRevocation(cfg ledger.Config, id string, w *wallet.Wallet) *LeaseRevocation {
	return &LeaseRevocation{w.PublicKey(), w.Sign(revokeBytes(cfg, id))}
}
func (r LeaseRevocation) Verify(cfg ledger.Config, id, owner string) bool {
	return validHash(id) && len(r.Key) == ed25519.PublicKeySize && wallet.AddressFromPublicKey(r.Key) == owner && ed25519.Verify(r.Key, revokeBytes(cfg, id), r.Signature)
}

type LeaseHead struct {
	Digest   string `json:"digest,omitempty"`
	Retired  bool   `json:"retired,omitempty"`
	ID       string `json:"id"`
	Revision uint64 `json:"revision,omitempty"`
	Revoked  bool   `json:"revoked,omitempty"`
}

const LeasePage = 64

type LeaseEvidence struct {
	SpreadSeats []spreadSeat        `json:"spread_seats,omitempty"`
	Retired     *retiredStorage     `json:"retired,omitempty"`
	Initial     *Lease              `json:"initial,omitempty"`
	Current     *Lease              `json:"current,omitempty"`
	Pending     *ledger.Transaction `json:"pending,omitempty"`
	Revocation  *LeaseRevocation    `json:"revocation,omitempty"`
	History     []Assignment        `json:"history,omitempty"`
}

func (e *Engine) LeaseHeads(after string) []LeaseHead {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg.Ledger.Config().Rotating() {
		return e.custodyHeadsLocked(after, LeasePage)
	}
	var out []LeaseHead
	for _, x := range e.state.Leases {
		if x.Lease.ID > after && (x.Reservation == nil || e.cfg.Ledger.StoragePaid(x.Lease.ID)) {
			out = append(out, LeaseHead{ID: x.Lease.ID, Revision: x.Lease.Revision})
		}
	}
	for id, x := range e.state.Retired {
		if id > after && x.Revocation != nil {
			out = append(out, LeaseHead{ID: id, Revoked: true})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) > LeasePage {
		out = out[:LeasePage]
	}
	return out
}
func (e *Engine) NeedsLease(h LeaseHead) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg.Ledger.Config().Rotating() {
		return e.needsCustodyLocked(h)
	}
	if !validHash(h.ID) {
		return false
	}
	if r, ok := e.state.Retired[h.ID]; ok {
		return h.Revoked && !r.Revoked
	}
	for _, x := range e.state.Leases {
		if x.Lease.ID == h.ID {
			return h.Revoked || x.Reservation != nil || h.Revision > x.Lease.Revision
		}
	}
	return true
}
func (e *Engine) LeaseEvidence(id string) (LeaseEvidence, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg.Ledger.Config().Rotating() {
		return e.custodyEvidenceLocked(id)
	}
	if t := e.state.Retired[id]; t.Revocation != nil {
		return LeaseEvidence{Revocation: t.Revocation, History: slices.Clone(t.Locations)}, true
	}
	for _, x := range e.state.Leases {
		if x.Lease.ID != id {
			continue
		}
		initial := x.Lease
		ev := LeaseEvidence{}
		if x.Original != nil {
			initial = *x.Original
			latest := cloneLease(x.Lease)
			ev.Current = &latest
		}
		first := cloneLease(initial)
		ev.Initial = &first
		ev.History = slices.Clone(x.RepairHistory)
		for _, tx := range e.state.Pending {
			if tx.Kind == ledger.StoragePayment && tx.ContractID == id {
				t := tx
				ev.Pending = &t
				break
			}
		}
		return ev, true
	}
	return LeaseEvidence{}, false
}

// Only called after authenticating the supplying genesis member. Cleanup history
// contains peer/hash pairs only. It never authorizes admission or rewards.
func (e *Engine) RecoverConfirmedLease(id string, ev LeaseEvidence) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	cfg := e.cfg.Ledger.Config()
	if cfg.Rotating() || !cfg.IsCommittee() || !validHash(id) || len(ev.History) > MaxAssignments {
		return errors.New("invalid committee lease evidence")
	}
	for _, a := range ev.History {
		if !validHash(a.Hash) || a.PeerID == "" || len(a.PeerID) > 128 {
			return errors.New("invalid custody history")
		}
	}
	if r := e.state.Retired[id]; r.Revoked {
		return nil
	}
	at := slices.IndexFunc(e.state.Leases, func(x leaseEntry) bool { return x.Lease.ID == id })
	var paid *ledger.Transaction
	for h := e.cfg.Ledger.Height(); h > 0; h-- {
		b, ok := e.cfg.Ledger.BlockAt(h)
		if !ok {
			break
		}
		for _, tx := range b.Transactions {
			if tx.Kind == ledger.StoragePayment && tx.ContractID == id {
				t := tx
				paid = &t
				break
			}
		}
		if paid != nil {
			break
		}
	}
	if ev.Revocation != nil {
		owner := ""
		if paid != nil {
			owner = paid.Sender()
		} else if at >= 0 {
			owner = e.state.Leases[at].Lease.Owner()
		} else if r, ok := e.state.Retired[id]; ok {
			owner = r.Owner
		}
		if owner == "" || !ev.Revocation.Verify(cfg, id, owner) {
			return errors.New("cannot yet establish owner for signed revocation")
		}
		oldLeases, oldPending := e.state.Leases, e.state.Pending
		if e.state.Retired == nil {
			e.state.Retired = map[string]retiredStorage{}
		}
		old, existed := e.state.Retired[id]
		t := old
		if at >= 0 {
			t = e.archiveLease(e.state.Leases[at])
			e.state.Leases = slices.Delete(slices.Clone(oldLeases), at, at+1)
		}
		t.Owner = owner
		t.Revoked = true
		t.Revocation = ev.Revocation
		t.Locations = mergeLocations(t.Locations, ev.History)
		e.state.Retired[id] = t
		e.state.Pending = slices.DeleteFunc(slices.Clone(oldPending), func(tx ledger.Transaction) bool { return tx.Kind == ledger.StoragePayment && tx.ContractID == id })
		if err := e.save(); err != nil {
			e.state.Leases = oldLeases
			e.state.Pending = oldPending
			if existed {
				e.state.Retired[id] = old
			} else {
				delete(e.state.Retired, id)
			}
			return err
		}
		return nil
	}
	x, err := recoverEntry(cfg, id, ev, paid)
	if err != nil {
		return err
	}
	if _, expired := e.state.Retired[id]; expired {
		return nil
	}
	if x.Lease.EndSlot <= e.currentSlot() {
		return errors.New("expired lease cannot authorize new writes")
	}
	old := e.state.Leases
	if at >= 0 {
		local := old[at]
		if x.Lease.Revision < local.Lease.Revision {
			return nil
		}
		if x.Lease.Revision == local.Lease.Revision {
			if !bytes.Equal(x.Lease.Signature, local.Lease.Signature) {
				return errors.New("conflicting owner revisions")
			}
			return nil
		}
		x.RepairHistory = mergeLocations(x.RepairHistory, local.RepairHistory, local.Lease.Assignments)
	} else if len(old) >= MaxLeases {
		return errors.New("lease count limit")
	}
	total := len(x.Lease.Assignments)
	for i, l := range old {
		if i != at {
			total += len(l.assignments())
		}
	}
	if total > MaxAssignments {
		return errors.New("proof workload limit")
	}
	e.state.Leases = slices.Clone(old)
	if at >= 0 {
		e.state.Leases[at] = x
	} else {
		e.state.Leases = append(e.state.Leases, x)
	}
	if err := e.save(); err != nil {
		e.state.Leases = old
		return err
	}
	return nil
}

func recoverEntry(cfg ledger.Config, id string, ev LeaseEvidence, paid *ledger.Transaction) (leaseEntry, error) {
	if paid == nil || ev.Initial == nil {
		return leaseEntry{}, errors.New("missing certified payment")
	}
	initial := *ev.Initial
	if initial.Verify(cfg) != nil || !paid.MatchesStorageTerms(cfg, initial.LogicalBytes, initial.UntilDeleted) || initial.Revision != 0 || initial.ID != id || initial.Owner() != paid.Sender() || !sameWeights(initial.Weights(), paid.Hosts) || initial.AutoRepair {
		return leaseEntry{}, errors.New("initial lease differs from certified payment")
	}
	x := leaseEntry{Lease: cloneLease(initial), RepairHistory: mergeLocations(ev.History)}
	if ev.Current != nil {
		n := *ev.Current
		if initial.SpreadRoute != "" || n.Verify(cfg) != nil || n.ID != id || n.Revision == 0 || n.Owner() != initial.Owner() || n.AutoRepair || !slices.Equal(initial.StandbyPeers, n.StandbyPeers) || n.StartSlot != initial.StartSlot || n.EndSlot != initial.EndSlot || n.LogicalBytes != initial.LogicalBytes {
			return leaseEntry{}, errors.New("invalid owner-signed recovery revision")
		}
		source := map[string]Assignment{}
		for _, a := range initial.Assignments {
			source[a.Hash] = a
		}
		seen := map[string]bool{}
		for _, a := range n.Assignments {
			orig, ok := source[a.Hash]
			if !ok || orig.Size != a.Size || orig.Root != a.Root || a.Address == n.Owner() {
				return leaseEntry{}, errors.New("recovery revision changed content")
			}
			seen[a.Hash] = true
		}
		if len(seen) != len(source) {
			return leaseEntry{}, errors.New("missing signed shard")
		}
		first := x.Lease
		x.Original = &first
		x.Lease = cloneLease(n)
		x.RepairHistory = mergeLocations(x.RepairHistory, initial.Assignments)
	}

	return x, nil
}
