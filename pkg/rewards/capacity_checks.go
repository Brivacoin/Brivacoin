package rewards

import (
	"context"
	"slices"
	"sort"
	"sync"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
)

// Preliminary, validator-local evidence only. Never persisted, imported from
// peers or used to grant upload admission. The ledger still requires a quorum
// of independently checking voters, and registration still binds the exact
// ciphertext, host and payment. Every result belongs to one lease revision.
type capacityKey struct {
	lease, peer, hash, root, host string
	revision                      uint64
	size                          uint32
}

func keyFor(l Lease, a Assignment) capacityKey {
	return capacityKey{l.ID, a.PeerID, a.Hash, a.Root, a.Address, l.Revision, a.Size}
}

// Keep the current proof round and both completed rounds still eligible
// for committee votes. A successful challenge cannot earn in two rounds.
type paidRound struct {
	slot uint64
	seen map[capacityKey]bool
}

type capacityChecks struct {
	paid     [3]paidRound
	verified map[capacityKey]time.Time
	reserved map[string]uint64
}

func (c *capacityChecks) paidAt(slot uint64, k capacityKey) bool {
	r := &c.paid[slot%uint64(len(c.paid))]
	return r.slot == slot && r.seen[k]
}

func (c *capacityChecks) recordPaid(slot uint64, k capacityKey) {
	r := &c.paid[slot%uint64(len(c.paid))]
	if r.slot != slot || r.seen == nil {
		*r = paidRound{slot, make(map[capacityKey]bool)}
	}
	r.seen[k] = true
}

type capacityJob struct {
	key        capacityKey
	assignment Assignment
}
type capacityResult struct {
	job capacityJob
	ok  bool
}

// Do not challenge paid shards for an already measured reservation on every
// round. Expire the hint as peers rotate. A new fee always needs fresh proofs.
func (e *Engine) NoteReservations(slot uint64, hosts []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.capacity.reserved == nil {
		e.capacity.reserved = map[string]uint64{}
	}
	for _, h := range hosts {
		e.capacity.reserved[h] = max(slot, e.capacity.reserved[h])
	}
}

// The previous test proof round allowed up to 20 minutes for a large file.
// Bound each partial result by the same limit. Once the whole file is ready
// the fee can settle at the next slot, without repeating prior network reads.
const maxProofAge = 20 * time.Minute

func (e *Engine) proofWork(now time.Time) []capacityJob {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.activeSigner() || e.fatal != nil || e.cfg.Ledger.StarterOpen() {
		return nil
	}
	e.pruneSettled()
	slot := e.currentSlot()
	hourly := e.cfg.Ledger.Config().HourlyPayouts()
	for h, at := range e.capacity.reserved {
		if at+3 < slot {
			delete(e.capacity.reserved, h)
		}
	}
	pending := make(map[string]bool, len(e.state.Pending))
	for _, tx := range e.state.Pending {
		pending[tx.ContractID] = true
	}
	keep := make(map[capacityKey]time.Time, len(e.capacity.verified))
	interval := time.Duration(e.cfg.Ledger.Config().SlotSeconds()) * time.Second
	var uploads, refresh, other []capacityJob
	for _, entry := range e.state.Leases {
		l := entry.Lease
		if l.StartSlot > slot || slot >= l.EndSlot || e.state.Retired[l.ID].Revoked || e.cfg.Ledger.Banned(l.Owner()) {
			continue
		}
		newFee := pending[l.ID] || e.activeReservation(entry)
		if !newFee && !e.cfg.Ledger.StoragePaid(l.ID) {
			continue
		}
		// Refresh one challenge per host for a complete pending file. With
		// large files, requiring every sample within one slot would make a
		// slow but honest host permanently ineligible for settlement.
		latest := make(map[string]time.Time)
		sample := make(map[string]capacityJob)
		for _, a := range entry.assignments() {
			if e.cfg.Ledger.Banned(a.Address) {
				continue
			}
			if _, reserved := e.capacity.reserved[a.Address]; !newFee && reserved {
				continue
			}
			k := keyFor(l, a)
			last, exists := e.capacity.verified[k]
			if exists && now.Sub(last) < maxProofAge && !now.Before(last) {
				keep[k] = last
				if newFee {
					if last.After(latest[a.PeerID]) {
						latest[a.PeerID] = last
						sample[a.PeerID] = capacityJob{k, a}
					}
					continue
				}
				if hourly && e.capacity.paidAt(slot, k) || !hourly && now.Sub(last) < interval {
					continue
				}
			}
			if newFee {
				uploads = append(uploads, capacityJob{k, a})
				latest[a.PeerID] = now // a new challenge is already scheduled
			} else {
				other = append(other, capacityJob{k, a})
			}
		}
		for id, job := range sample {
			if now.Sub(latest[id]) >= interval {
				refresh = append(refresh, job)
			}
		}
	}
	e.capacity.verified = keep
	if hourly {
		// A large backlog of uploads must not crowd out checks of paid
		// leases. Give the oldest paid challenge on each peer first turn.
		sort.SliceStable(other, func(i, j int) bool {
			return keep[other[i].key].Before(keep[other[j].key])
		})
		var first, rest []capacityJob
		seen := map[string]bool{}
		for _, j := range other {
			if !seen[j.key.peer] {
				first = append(first, j)
				seen[j.key.peer] = true
			} else {
				rest = append(rest, j)
			}
		}
		return append(append(append(first, uploads...), refresh...), rest...)
	}
	return append(append(uploads, refresh...), other...)
}

// A single dispatcher per validator, with at most eight outstanding challenges
// and one per destination. A sleeping host cannot occupy every worker or block
// a slot. Never hold the engine or committee mutex during remote I/O.
func (e *Engine) RunCapacityProofs(ctx context.Context) {
	const workers = 8
	var running sync.WaitGroup
	defer running.Wait()
	results := make(chan capacityResult, workers)
	active := map[string]capacityKey{}
	retry := map[capacityKey]time.Time{}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var peers []string
	var jobs map[string][]capacityJob
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			// Backoff uses real elapsed time, independent of the ledger clock.
			for k, until := range retry {
				if !now.Before(until) {
					delete(retry, k)
				}
			}
			jobs = make(map[string][]capacityJob)
			peers = peers[:0]
			for _, j := range e.proofWork(e.cfg.Now()) {
				peer := j.key.peer
				if _, waiting := retry[j.key]; waiting || active[peer] == j.key {
					continue
				}
				if len(jobs[peer]) == 0 {
					if _, busy := active[peer]; !busy {
						peers = append(peers, peer)
					}
				}
				jobs[peer] = append(jobs[peer], j)
			}
		case r := <-results:
			k := r.job.key
			delete(active, k.peer)
			if len(jobs[k.peer]) != 0 {
				peers = append(peers, k.peer)
			}
			now := e.cfg.Now()
			e.mu.Lock()
			if r.ok {
				e.capacity.verified[k] = now
				if e.cfg.Ledger.Config().HourlyPayouts() && e.cfg.Ledger.StoragePaid(k.lease) {
					e.capacity.recordPaid(e.currentSlot(), k)
				}
			} else {
				delete(e.capacity.verified, k)
				retry[k] = time.Now().Add(2 * time.Second)
			}
			e.mu.Unlock()
		}
		for len(active) < workers && len(peers) > 0 && ctx.Err() == nil {
			id := peers[0]
			peers = peers[1:]
			j := jobs[id][0]
			jobs[id] = jobs[id][1:]
			active[id] = j.key
			running.Add(1)
			go func() {
				defer running.Done()
				ok, err := e.verifyAssignment(ctx, j.assignment)
				results <- capacityResult{j, ok && err == nil}
			}()
		}
	}
}

// ReadyCapacity is a local read only. It may omit a transfer until a later
// round. No grace is given to an expired, revoked, repriced or superseded fee.
// Paid hosts without a signed reservation earn for fresh, distinct copies.
func (e *Engine) ReadyCapacity(slot uint64) ([]ledger.Transaction, []ledger.HostWeight) {
	e.mu.Lock()
	defer e.mu.Unlock()
	hourly := e.cfg.Ledger.Config().HourlyPayouts()
	if !e.activeSigner() || e.fatal != nil || len(e.capacity.verified) == 0 && !hourly {
		return nil, nil
	}
	now := e.cfg.Now()
	lg := e.cfg.Ledger
	pending := make(map[string]ledger.Transaction, len(e.state.Pending))
	for _, tx := range e.state.Pending {
		if tx.Kind == ledger.StoragePayment && tx.Nonce == lg.Nonce(tx.Sender())+1 && tx.Amount <= lg.Balance(tx.Sender()) && lg.CheckStorageRateForSlot(tx, slot) == nil {
			pending[tx.ContractID] = tx
		}
	}
	var ready []ledger.Transaction
	byHost := map[string]uint64{}
	counted := map[[2]string]bool{}
	liveAge := time.Duration(lg.Config().SlotSeconds()) * time.Second * 2
	for _, entry := range e.state.Leases {
		l := entry.Lease
		if slot < l.StartSlot || slot >= l.EndSlot || e.state.Retired[l.ID].Revoked || e.cfg.Ledger.Banned(l.Owner()) {
			continue
		}
		tx, unpaid := pending[l.ID]
		if !unpaid && !lg.StoragePaid(l.ID) {
			continue
		}
		complete := true
		live := map[string]bool{}
		for _, a := range entry.assignments() {
			if lg.Banned(a.Address) {
				complete = false
				continue
			}
			k := keyFor(l, a)
			at, ok := e.capacity.verified[k]
			age := now.Sub(at)
			if !unpaid && hourly {
				ok = e.capacity.paidAt(slot, k)
				age = 0 // scoped to the requested round, independent of later checks
			}
			if !ok || age < 0 || age >= maxProofAge {
				complete = false
				continue
			}
			if unpaid {
				live[a.PeerID] = live[a.PeerID] || age < liveAge
			} else if age < liveAge {
				key := [2]string{a.PeerID, a.Hash}
				if !counted[key] {
					counted[key] = true
					byHost[a.Address] += uint64(a.Size)
				}
			}
		}
		for _, ok := range live {
			complete = complete && ok
		}
		if unpaid && complete && l.Revision == 0 && l.Owner() == tx.Sender() && sameWeights(l.Weights(), tx.Hosts) && tx.MatchesStorageTerms(lg.Config(), l.LogicalBytes, l.UntilDeleted) {
			tx.PublicKey = slices.Clone(tx.PublicKey)
			tx.Signature = slices.Clone(tx.Signature)
			tx.Hosts = slices.Clone(tx.Hosts)
			ready = append(ready, tx)
		}
	}
	sort.Slice(ready, func(i, j int) bool { return ready[i].ID() < ready[j].ID() })
	return ready, weights(byHost)
}
