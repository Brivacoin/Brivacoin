package rewards

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sort"

	"brivacoin.local/ibr/pkg/ledger"
	"github.com/libp2p/go-libp2p/core/peer"
)

func (e *Engine) activeSigner() bool {
	cfg := e.cfg.Ledger.Config()
	if !cfg.Rotating() {
		return true
	}
	_, ok := cfg.CommitteeIndex(e.cfg.Signer.PublicKey())
	return ok && !e.cfg.Ledger.Banned(e.cfg.Signer.Address())
}

func (e *Engine) excluded(l Lease) bool {
	if !e.cfg.Ledger.Config().Rotating() {
		return false
	}
	if e.cfg.Ledger.Banned(l.Owner()) {
		return true
	}
	for _, a := range l.Assignments {
		if e.cfg.Ledger.Banned(a.Address) {
			return true
		}
	}
	return false
}

// ApplySanctions retires the affected owner's network contracts. A host
// sanction never retires someone else's file placed on that host.
func (e *Engine) ApplySanctions() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fatal != nil {
		return e.fatal
	}
	if !e.cfg.Ledger.Config().Rotating() {
		return nil
	}
	banned := e.cfg.Ledger.Banned
	if !slices.ContainsFunc(e.state.Leases, func(x leaseEntry) bool { return banned(x.Lease.Owner()) }) && !slices.ContainsFunc(e.state.Pending, func(t ledger.Transaction) bool { return banned(t.Sender()) }) {
		return nil
	}
	old := e.state
	e.state.Leases = slices.Clone(old.Leases)
	e.state.Retired = maps.Clone(old.Retired)
	e.state.Pending = slices.Clone(old.Pending)
	e.pruneSettled()
	if err := e.save(); err != nil {
		e.state = old
		return err
	}
	return nil
}

// Canonicalize only unordered metadata. Reordering the primary assignments
// would change the owner's signature and the definition of a copy bucket.
func orderedLocations(loc []Assignment) []Assignment {
	out := mergeLocations(loc)
	sort.Slice(out, func(i, j int) bool {
		if out[i].PeerID != out[j].PeerID {
			return out[i].PeerID < out[j].PeerID
		}
		return out[i].Hash < out[j].Hash
	})
	return out
}

func canonicalEntry(x leaseEntry) leaseEntry {
	x.Reservation = nil
	x.Lease = cloneLease(x.Lease)
	if x.Original != nil {
		orig := cloneLease(*x.Original)
		x.Original = &orig
	}
	x.SpreadSeats = slices.Clone(x.SpreadSeats)
	sort.Slice(x.SpreadSeats, func(i, j int) bool { return x.SpreadSeats[i].Bucket < x.SpreadSeats[j].Bucket })
	x.RepairHistory = orderedLocations(x.RepairHistory)
	return x
}

func archiveEvidence(r retiredStorage) LeaseEvidence {
	r.Locations = orderedLocations(r.Locations)
	if r.Evidence != nil {
		x := canonicalEntry(*r.Evidence)
		r.Evidence = &x
	}
	if r.Revocation != nil {
		r.Revocation = &LeaseRevocation{Key: slices.Clone(r.Revocation.Key), Signature: slices.Clone(r.Revocation.Signature)}
	}
	return LeaseEvidence{Retired: &r}
}

func signedEvidence(x leaseEntry) LeaseEvidence {
	x = canonicalEntry(x)
	ev := LeaseEvidence{Initial: &x.Lease, History: x.RepairHistory, SpreadSeats: x.SpreadSeats}
	if x.Original != nil {
		ev.Initial = x.Original
		ev.Current = &x.Lease
	}
	return ev
}

func (e *Engine) custodyEvidenceLocked(id string) (LeaseEvidence, bool) {
	if r, ok := e.state.Retired[id]; ok && r.Evidence != nil && e.paidContract(id, r.Owner) {
		return archiveEvidence(r), true
	}
	for _, x := range e.state.Leases {
		if x.Lease.ID == id && !x.TrustedBootstrap && e.paidContract(id, x.Lease.Owner()) {
			return signedEvidence(x), true
		}
	}
	return LeaseEvidence{}, false
}

func custodyHead(id string, ev LeaseEvidence) LeaseHead {
	h := LeaseHead{ID: id}
	if ev.Current != nil {
		h.Revision = ev.Current.Revision
	}
	if r := ev.Retired; r != nil {
		h.Retired = true
		h.Revoked = r.Revoked
		if r.Evidence != nil {
			h.Revision = r.Evidence.Lease.Revision
		}
	}
	sum := sha256.New()
	sum.Write([]byte("IBR/custody/lease/v1\x00" + id + "\x00"))
	_ = json.NewEncoder(sum).Encode(ev)
	h.Digest = hex.EncodeToString(sum.Sum(nil))
	return h
}

func (e *Engine) custodyHeadsLocked(after string, limit int) []LeaseHead {
	var ids []string
	for _, x := range e.state.Leases {
		if x.Lease.ID > after && !x.TrustedBootstrap && e.paidContract(x.Lease.ID, x.Lease.Owner()) {
			ids = append(ids, x.Lease.ID)
		}
	}
	for id, r := range e.state.Retired {
		if id > after && r.Evidence != nil && e.paidContract(id, r.Owner) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	if limit > 0 && len(ids) > limit {
		ids = ids[:limit]
	}
	var out []LeaseHead
	for _, id := range ids {
		if ev, ok := e.custodyEvidenceLocked(id); ok {
			out = append(out, custodyHead(id, ev))
		}
	}
	return out
}

// CustodyDigest binds successor consent to the paid manifest set, including
// owner revisions, copy seats and historical cleanup references. Pending
// reservations and mutable proof caches are never part of a handover.
// An empty result means incomplete custody and cannot signal readiness.
func (e *Engine) CustodyDigest() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fatal != nil {
		return ""
	}
	heads := e.custodyHeadsLocked("", 0)
	if len(heads) != e.cfg.Ledger.PaidContractCount() {
		return ""
	}
	sum := sha256.New()
	sum.Write([]byte("IBR/custody/handoff/v1\x00" + ledger.GenesisID(e.cfg.Ledger.Config()) + "\x00"))
	_ = json.NewEncoder(sum).Encode(heads)
	return hex.EncodeToString(sum.Sum(nil))
}

func (e *Engine) needsCustodyLocked(h LeaseHead) bool {
	if !validHash(h.ID) || !validHash(h.Digest) || !e.cfg.Ledger.StoragePaid(h.ID) {
		return false
	}
	if ev, ok := e.custodyEvidenceLocked(h.ID); ok {
		old := custodyHead(h.ID, ev)
		if old.Retired && !h.Retired || old.Revoked && !h.Revoked || old.Revision > h.Revision {
			return false
		}
		return old != h
	}
	return true
}

// Rebuild a record solely from owner signatures and certified payment plus
// the copy destinations independently attested by a quorum of current seats.
func (e *Engine) validateCustodyLocked(id string, ev LeaseEvidence) (leaseEntry, error) {
	cfg := e.cfg.Ledger.Config()
	paid, ok := e.cfg.Ledger.StoragePayment(id)
	bad := errors.New("inconsistent signed custody evidence")
	if !ok || ev.Pending != nil || ev.Revocation != nil || ev.Retired != nil || len(ev.History) > MaxAssignments {
		return leaseEntry{}, bad
	}
	x, err := recoverEntry(cfg, id, ev, &paid)
	if err != nil {
		return leaseEntry{}, err
	}
	x.SpreadSeats = slices.Clone(ev.SpreadSeats)
	if !x.validSpreadSeats() {
		return leaseEntry{}, bad
	}
	known := map[string]bool{}
	for _, a := range x.Lease.Assignments {
		if a.Address == x.Lease.Owner() {
			return leaseEntry{}, bad
		}
		known[a.Hash] = true
	}
	for _, a := range x.RepairHistory {
		if _, err := peer.Decode(a.PeerID); err != nil || !known[a.Hash] {
			return leaseEntry{}, bad
		}
	}
	if x.Lease.SpreadRoute != "" {
		var wanted []Assignment
		for _, seat := range x.SpreadSeats {
			for _, a := range x.Lease.spreadParts(seat.Bucket) {
				wanted = append(wanted, Assignment{PeerID: seat.Host, Hash: a.Hash})
			}
		}
		if !sameLocations(x.RepairHistory, wanted) {
			return leaseEntry{}, bad
		}
	}
	if custodyHead(id, signedEvidence(x)) != custodyHead(id, ev) {
		return leaseEntry{}, bad
	}
	return x, nil
}

func sameLocations(a, b []Assignment) bool {
	return slices.EqualFunc(orderedLocations(a), orderedLocations(b), func(x, y Assignment) bool { return x.PeerID == y.PeerID && x.Hash == y.Hash })
}

func (e *Engine) validArchiveLocked(id string, r retiredStorage) bool {
	if r.Evidence == nil || len(r.Locations) > 2*MaxAssignments {
		return false
	}
	x := *r.Evidence
	if x.TrustedBootstrap || x.Reservation != nil || len(x.Repaired) != 0 || r.Owner != x.Lease.Owner() || r.Spread != (x.Lease.SpreadRoute != "") || r.Standby != x.standby() {
		return false
	}
	if _, err := e.validateCustodyLocked(id, signedEvidence(x)); err != nil {
		return false
	}
	if !sameLocations(r.Locations, mergeLocations(x.Lease.Assignments, x.RepairHistory)) {
		return false
	}
	if r.Revocation != nil {
		return r.Revoked && r.Revocation.Verify(e.cfg.Ledger.Config(), id, r.Owner)
	}
	if r.Revoked {
		return e.cfg.Ledger.Banned(r.Owner)
	}
	return x.Lease.EndSlot <= e.currentSlot()
}

// RecoverCertifiedCustody is called only after matching this complete head
// on distinct authenticated seats of the current voting quorum. The payload
// may come from any of those seats. It cannot authorize new payment.
func (e *Engine) RecoverCertifiedCustody(h LeaseHead, ev LeaseEvidence) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	bad := errors.New("invalid or stale committee custody evidence")
	if e.fatal != nil {
		return e.fatal
	}
	if !e.cfg.Ledger.Config().Rotating() || !validHash(h.ID) || custodyHead(h.ID, ev) != h {
		return bad
	}
	if !e.needsCustodyLocked(h) {
		return nil
	}
	var x leaseEntry
	var r retiredStorage
	if ev.Retired != nil {
		if !e.validArchiveLocked(h.ID, *ev.Retired) || custodyHead(h.ID, archiveEvidence(*ev.Retired)) != h {
			return bad
		}
		r = *archiveEvidence(*ev.Retired).Retired
		x = *r.Evidence
	} else {
		var err error
		x, err = e.validateCustodyLocked(h.ID, ev)
		if err != nil {
			return err
		}
		if e.cfg.Ledger.Banned(x.Lease.Owner()) || x.Lease.EndSlot < e.currentSlot() {
			return bad
		}
	}
	old := e.state
	at := slices.IndexFunc(old.Leases, func(y leaseEntry) bool { return y.Lease.ID == h.ID })
	if at >= 0 {
		current := old.Leases[at]
		if current.Lease.Revision == x.Lease.Revision && !bytes.Equal(current.Lease.Signature, x.Lease.Signature) {
			return bad
		}
	}
	next := slices.Clone(old.Leases)
	if at >= 0 {
		next = slices.Delete(next, at, at+1)
	}
	if ev.Retired == nil {
		total := len(x.Lease.Assignments)
		for _, entry := range next {
			total += len(entry.assignments())
		}
		if len(next) >= MaxLeases || total > MaxAssignments {
			return errors.New("recovered proof workload too large")
		}
		next = append(next, x)
	} else {
		e.state.Retired = maps.Clone(old.Retired)
		if e.state.Retired == nil {
			e.state.Retired = make(map[string]retiredStorage)
		}
		e.state.Retired[h.ID] = r
	}
	e.state.Leases = next
	e.state.Pending = slices.DeleteFunc(slices.Clone(old.Pending), func(t ledger.Transaction) bool { return t.Kind == ledger.StoragePayment && t.ContractID == h.ID })
	if err := e.save(); err != nil {
		e.state = old
		return err
	}
	return nil
}
