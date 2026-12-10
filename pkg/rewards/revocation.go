package rewards

import (
	"errors"
	"slices"

	"brivacoin.local/ibr/pkg/ledger"
)

// ErrUnknownStorageLease means the coordinator cannot establish prior custody.
// Callers can forget local metadata but cannot claim to have erased remote data.
var ErrUnknownStorageLease = errors.New("no registered custody record for this storage lease")

// A settled payment commits to recipients and price; it cannot reconstruct a
// missing shard manifest. Keep known historical locations after expiry. Never
// use locations from a caller-supplied lease to authorize a remote deletion.
type retiredStorage struct {
	Evidence   *leaseEntry      `json:"signed_custody,omitempty"`
	Spread     bool             `json:"spread,omitempty"`
	Standby    string           `json:"standby,omitempty"`
	Revocation *LeaseRevocation `json:"committee_revocation,omitempty"`

	Owner     string       `json:"owner"`
	Locations []Assignment `json:"locations,omitempty"`
	Revoked   bool         `json:"revoked,omitempty"`
}

func hasLocation(locations []Assignment, peerID, hash string) bool {
	return slices.ContainsFunc(locations, func(a Assignment) bool {
		return a.PeerID == peerID && a.Hash == hash
	})
}

func mergeLocations(groups ...[]Assignment) []Assignment {
	seen := make(map[string]struct{})
	var out []Assignment
	for _, group := range groups {
		for _, a := range group {
			key := a.PeerID + "/" + a.Hash
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			// A cleanup ref requires only the peer and ciphertext digest.
			out = append(out, Assignment{PeerID: a.PeerID, Hash: a.Hash})
		}
	}
	return out
}

// Must hold e.mu. No owner key or content key is retained here.
func (e *Engine) archiveLease(entry leaseEntry) retiredStorage {
	if e.state.Retired == nil {
		e.state.Retired = make(map[string]retiredStorage)
	}
	id := entry.Lease.ID
	if old, exists := e.state.Retired[id]; exists {
		return old
	}
	r := retiredStorage{Spread: entry.Lease.SpreadRoute != "", Standby: entry.standby(), Owner: entry.Lease.Owner(), Locations: mergeLocations(entry.Lease.Assignments, entry.Repaired, entry.RepairHistory)}
	if e.cfg.Ledger.Config().Rotating() {
		entry.Reservation = nil
		r.Evidence = &entry
	}
	e.state.Retired[id] = r
	return r
}

// RevokeStorage is called only after authenticating the wallet/peer identity.
// Both the presented owner's signature and the recorded owner's identity must
// agree. Returned pairs are distinct known or possibly-written ciphertext
// locations; a peer can confirm they were absent. The original upfront
// transaction stays on the ledger. Unsettled payments are removed atomically.
func (e *Engine) RevokeStorage(owner string, signed Lease) ([]Assignment, error) {
	return e.RevokeWithEvidence(owner, signed, nil)
}

func (e *Engine) RevokeWithEvidence(owner string, signed Lease, r *LeaseRevocation) ([]Assignment, error) {
	if e.cfg.Ledger.Config().IsCommittee() && (r == nil || !r.Verify(e.cfg.Ledger.Config(), signed.ID, owner)) {
		return nil, errors.New("missing owner's signed storage revocation")
	}
	if err := signed.Verify(e.cfg.Ledger.Config()); err != nil {
		return nil, err
	}
	if owner != signed.Owner() {
		return nil, errors.New("storage revocation requires the signing owner")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fatal != nil {
		return nil, e.fatal
	}
	id := signed.ID
	prior, archived := e.state.Retired[id]
	if archived && prior.Owner != owner {
		return nil, errors.New("storage lease belongs to a different wallet")
	}
	if archived && prior.Revoked {
		return slices.Clone(prior.Locations), nil
	}
	index := slices.IndexFunc(e.state.Leases, func(entry leaseEntry) bool {
		return entry.Lease.ID == id
	})
	if index < 0 && !archived {
		return nil, ErrUnknownStorageLease
	}
	if index >= 0 && e.state.Leases[index].Lease.Owner() != owner {
		return nil, errors.New("storage lease belongs to a different wallet")
	}
	record := prior
	oldLeases, oldPending := e.state.Leases, e.state.Pending
	if index >= 0 {
		record = e.archiveLease(e.state.Leases[index])
		e.state.Leases = slices.Delete(slices.Clone(oldLeases), index, index+1)
	}
	record.Revoked = true
	record.Revocation = r
	e.state.Retired[id] = record
	e.state.Pending = slices.DeleteFunc(slices.Clone(oldPending), func(tx ledger.Transaction) bool {
		return tx.Kind == ledger.StoragePayment && tx.ContractID == id
	})
	if err := e.save(); err != nil {
		e.state.Leases, e.state.Pending = oldLeases, oldPending
		if archived {
			e.state.Retired[id] = prior
		} else {
			delete(e.state.Retired, id)
		}
		return nil, err
	}
	if g := e.repairGrant; g != nil && g.LeaseID == id {
		e.repairGrant = nil
	}
	return slices.Clone(record.Locations), nil
}

// AllowPurge authorizes release of this single lease reference on the
// authenticated destination. Local reference counts keep shared ciphertext and
// untracked legacy data intact. A revoked contract can never admit new writes.
func (e *Engine) AllowPurge(owner, leaseID, hash, host string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	r, ok := e.state.Retired[leaseID]
	if e.fatal != nil || !ok || r.Owner != owner {
		return false
	}
	if e.cfg.Ledger.Config().Rotating() && e.cfg.Ledger.Banned(owner) {
		if !e.cfg.Ledger.StoragePaidBy(leaseID, owner) || !e.validArchiveLocked(leaseID, r) {
			return false
		}
		return hasLocation(r.Locations, host, hash)
	}
	if !r.Revoked || (e.cfg.Ledger.Config().Rotating() && (r.Revocation == nil || !r.Revocation.Verify(e.cfg.Ledger.Config(), leaseID, owner))) {
		return false
	}
	// A voter that was asleep during the write can still confirm a purge
	// for exact hashes delegated by the owner to a standby or automatic copy.
	return hasLocation(r.Locations, host, hash) || (host != "" && (r.Spread || r.Standby == host) && slices.ContainsFunc(r.Locations, func(a Assignment) bool { return a.Hash == hash }))
}
