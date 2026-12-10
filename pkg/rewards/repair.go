package rewards

import (
	"errors"
	"slices"
)

// An opt-in owner's signed commitments and settled upfront fee are immutable.
// The proof coordinator may change only the placement of those same shards
// during the funded term. New proof rewards follow verified current holders.
type RepairWrite struct {
	LeaseID string
	EndSlot uint64
	To Assignment
	Replace string
}

func (e leaseEntry) assignments() []Assignment {
	if len(e.Repaired) > 0 {
		return e.Repaired
	}
	return e.Lease.Assignments
}

func (l Lease) ValidateRepairLocations(placements []Assignment) error {
	return validateRepaired(l, placements)
}

func validateRepaired(base Lease, placements []Assignment) error {
	if !base.AutoRepair {
		return errors.New("owner did not delegate replica repair")
	}
	type content struct {
		root string
		size uint32
	}
	original := map[string]content{}
	for _, a := range base.Assignments {
		original[a.Hash] = content{a.Root, a.Size}
	}
	seen := map[string]bool{}
	peerWallet := map[string]string{}
	walletPeer := map[string]string{}
	for _, a := range placements {
		if original[a.Hash] != (content{a.Root, a.Size}) || a.Address == base.Owner() {
			return errors.New("repair changes an owner's shard or pays the owner")
		}
		if w, ok := peerWallet[a.PeerID]; ok && w != a.Address {
			return errors.New("conflicting peer wallet")
		}
		if p, ok := walletPeer[a.Address]; ok && p != a.PeerID {
			return errors.New("multiple hosts share a payout wallet")
		}
		peerWallet[a.PeerID], walletPeer[a.Address] = a.Address, a.PeerID
		seen[a.Hash] = true
	}
	if len(seen) != len(original) {
		return errors.New("repair drops original content")
	}
	base.Assignments = placements
	return base.verifyPlacements()
}

// RepairLease identifies the immutable lease and its most recent durable
// placements. Callers receive fresh slices, without access to owner keys.
type RepairLease struct {
	ID string
	Owner string
	Assignments []Assignment
}

func (e *Engine) RepairableLeases() []RepairLease {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []RepairLease
	if e.fatal != nil {
		return out
	}
	slot := e.currentSlot()
	for _, entry := range e.state.Leases {
		l := entry.Lease
		if entry.TrustedBootstrap || !l.AutoRepair || l.StartSlot > slot || l.EndSlot <= slot || !e.cfg.Ledger.StoragePaid(l.ID) {
			continue
		}
		out = append(out, RepairLease{l.ID, l.Owner(), slices.Clone(entry.assignments())})
	}
	return out
}

// Caller must hold e.mu. Placement changes are copy-on-write so an in-flight
// proof round keeps its original assignments until the next block.
func (e *Engine) repairChange(id string, dest Assignment, replace string) (int, []Assignment, error) {
	if e.fatal != nil {
		return 0, nil, e.fatal
	}
	total := 0
	for _, entry := range e.state.Leases {
		total += len(entry.assignments())
	}
	for i, entry := range e.state.Leases {
		l := entry.Lease
		if l.ID != id {
			continue
		}
		if entry.TrustedBootstrap || !l.AutoRepair || l.EndSlot <= e.currentSlot() || !e.paidContract(id, l.Owner()) {
			return 0, nil, errors.New("repair requires a live funded authorized lease")
		}
		next := slices.Clone(entry.assignments())
		if replace == "" {
			if total >= MaxAssignments {
				return 0, nil, errors.New("proof workload full")
			}
			next = append(next, dest)
		} else {
			idx := slices.IndexFunc(next, func(a Assignment) bool { return a.Hash == dest.Hash && a.PeerID == replace })
			if idx < 0 || replace == dest.PeerID {
				return 0, nil, errors.New("invalid repair replacement")
			}
			next[idx] = dest
		}
		if err := validateRepaired(l, next); err != nil {
			return 0, nil, err
		}
		return i, next, nil
	}
	return 0, nil, errors.New("unknown repair contract")
}

// BeginRepair reserves only the exact write approved by the worker. Its
// in-memory authorization disappears on restart, while committed repairs persist.
// A retry of an interrupted write is deduplicated by the destination vault.
func (e *Engine) BeginRepair(id string, dest Assignment, replace string) (*RepairWrite, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.repairGrant != nil {
		return nil, errors.New("repair in progress")
	}
	i, _, err := e.repairChange(id, dest, replace)
	if err != nil {
		return nil, err
	}
	// The destination can persist ciphertext before sending its receipt. Keep
	// it as a potential holder across crashes, failed read-backs and revocation.
	entry := &e.state.Leases[i]
	if !hasLocation(entry.RepairHistory, dest.PeerID, dest.Hash) {
		old := entry.RepairHistory
		entry.RepairHistory = mergeLocations(old, []Assignment{dest})
		if err := e.save(); err != nil {
			entry.RepairHistory = old
			return nil, err
		}
	}
	g := &RepairWrite{LeaseID: id, EndSlot: e.state.Leases[i].Lease.EndSlot, To: dest, Replace: replace}
	e.repairGrant = g
	return g, nil
}

// FinishRepair runs only after the worker obtained an exact write receipt
// and an independent full read-back from the same target over libp2p.
func (e *Engine) FinishRepair(grant *RepairWrite, verified bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.repairGrant != grant || grant == nil {
		return errors.New("repair grant expired")
	}
	e.repairGrant = nil
	if !verified {
		return nil
	}
	i, next, err := e.repairChange(grant.LeaseID, grant.To, grant.Replace)
	if err != nil {
		return err
	}
	old := e.state.Leases[i].Repaired
	e.state.Leases[i].Repaired = next
	if err := e.save(); err != nil {
		e.state.Leases[i].Repaired = old
		return err
	}
	return nil
}

func (e *Engine) RepairLocations(owner, id string) ([]Assignment, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, entry := range e.state.Leases {
		if entry.Lease.ID == id && entry.Lease.AutoRepair && entry.Lease.Owner() == owner {
			return slices.Clone(entry.assignments()), nil
		}
	}
	return nil, errors.New("repair locations unavailable")
}
