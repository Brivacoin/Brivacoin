package rewards

import (
	"errors"
	"slices"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
	"github.com/libp2p/go-libp2p/core/peer"
)

func standbyNetwork(c ledger.Config) bool {
	return !c.Rotating() && c.IsLab() && c.IsCommittee() && c.CommitteeSize() == 3
}

// The owner can give one additional peer permission to hold the exact
// ciphertext. Chargeable assignments and proof weights remain unchanged.
func (l Lease) validateStandby() error {
	if len(l.StandbyPeers) == 0 {
		return nil
	}
	if len(l.StandbyPeers) != 1 || l.AutoRepair {
		return errors.New("invalid standby authorization")
	}
	host := l.StandbyPeers[0]
	if _, err := peer.Decode(host); err != nil {
		return errors.New("invalid standby peer")
	}
	hosts := map[string]bool{host: true}
	copies := make(map[string]int)
	for _, a := range l.Assignments {
		hosts[a.PeerID] = true
		if a.PeerID != host {
			copies[a.Hash]++
		}
		if copies[a.Hash] >= policy.MaxShardCopies || len(hosts) > policy.MaxUploadHosts {
			return errors.New("standby exceeds placement limits")
		}
	}
	return nil
}

// Only new contracts explicitly signed for this peer may be pulled. A
// placement revision never grants fallback rights to a legacy contract.
func (entry leaseEntry) standby() string {
	l := entry.Lease
	if len(l.StandbyPeers) != 1 || entry.TrustedBootstrap {
		return ""
	}
	if entry.Original != nil && !slices.Equal(l.StandbyPeers, entry.Original.StandbyPeers) {
		return ""
	}
	return l.StandbyPeers[0]
}

func (e *Engine) StandbyLeases(host, address string) []RepairLease {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fatal != nil || !standbyNetwork(e.cfg.Ledger.Config()) || host == "" {
		return nil
	}
	now := e.currentSlot()
	var jobs []RepairLease
	for _, entry := range e.state.Leases {
		l := entry.Lease
		if entry.standby() != host || l.Owner() == address || l.EndSlot <= now || l.StartSlot > now {
			continue
		}
		// Even a signed revision can be interrupted between the quorum's
		// approval and delivery. Only the vault knows if the write completed.
		var work []Assignment
		for _, a := range l.Assignments {
			if a.PeerID != host {
				work = append(work, a)
			}
		}
		if len(work) > 0 && e.paidContract(l.ID, l.Owner()) {
			jobs = append(jobs, RepairLease{ID: l.ID, Owner: l.Owner(), Assignments: work})
		}
	}
	return jobs
}

// Record possible custody before the write. A deletion quorum intersects
// every approval quorum, including if the owner was offline for the repair.
func (e *Engine) AuthorizeStandby(host, address, id, hash string, size uint32) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fatal != nil {
		return e.fatal
	}
	if !standbyNetwork(e.cfg.Ledger.Config()) || host == "" {
		return errors.New("standby unavailable")
	}
	for i := range e.state.Leases {
		entry := &e.state.Leases[i]
		l := entry.Lease
		if l.ID != id || entry.standby() != host || address == l.Owner() || l.StartSlot > e.currentSlot() || l.EndSlot <= e.currentSlot() {
			continue
		}
		if !slices.ContainsFunc(l.Assignments, func(a Assignment) bool { return a.Hash == hash && a.Size == size && a.PeerID != host }) || !e.paidContract(id, l.Owner()) {
			break
		}
		if hasLocation(entry.RepairHistory, host, hash) {
			return nil
		}
		old := entry.RepairHistory
		// Reserve cleanup for this explicitly authorized file in one durable
		// operation. Receipt loss or a crash may leave a partially filled file.
		refs := make([]Assignment, 0, len(l.Assignments))
		for _, a := range l.Assignments {
			refs = append(refs, Assignment{Hash: a.Hash, PeerID: host})
		}
		next := mergeLocations(old, refs)
		if len(next) > MaxAssignments {
			return errors.New("standby custody limit")
		}
		entry.RepairHistory = next
		if err := e.save(); err != nil {
			entry.RepairHistory = old
			return err
		}
		return nil
	}
	return errors.New("standby requires exact owner authorization and confirmed payment")
}
