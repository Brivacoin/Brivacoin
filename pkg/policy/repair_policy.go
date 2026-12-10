package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"time"
)

// The proof coordinator uses this planner to repair owner-authorized, paid
// testnet leases. Authorization, encrypted transfers and read-back verification
// are performed by the worker before it commits replacement placements.
const (
	RepairHeartbeat      = time.Minute
	RepairMisses         = 3
	RepairObservationGap = 90 * time.Second
	RepairCriticalCopies = 2
)

type RepairObservation struct {
	At        time.Time
	Reachable bool
	Misses    int
}

// ObserveRepairHeartbeat treats duplicate or stale observations conservatively.
// A suspended observer cannot turn elapsed wall-clock time into evidence.
func ObserveRepairHeartbeat(previous RepairObservation, at time.Time, reachable bool) RepairObservation {
	if at.IsZero() {
		return previous
	}
	if !previous.At.IsZero() && !at.After(previous.At) {
		return previous
	}
	next := RepairObservation{At: at, Reachable: reachable}
	if !reachable {
		next.Misses = 1
		elapsed := at.Sub(previous.At)
		if !previous.At.IsZero() && !previous.Reachable && elapsed <= RepairObservationGap {
			if elapsed < RepairHeartbeat {
				return previous
			}
			next.Misses = previous.Misses + 1
			if next.Misses > RepairMisses {
				next.Misses = RepairMisses
			}
		}
	}
	return next
}

// A reported missing host is only an observation, not proof of destruction.
func (o RepairObservation) fresh(now time.Time) bool {
	return !o.At.IsZero() && !now.Before(o.At) && now.Sub(o.At) <= RepairObservationGap
}

type RepairShard struct {
	Hash    string
	Holders []string // previously acknowledged replicas
}

type RepairCandidate struct {
	ID        string
	FreeSlots uint64 // independently admitted capacity, rechecked before write
}

type RepairAction struct {
	Hash        string
	Source      string
	Destination string
	Replace     string // empty = add replica; nonempty = replace only after commit
	Critical    bool
}

type RepairPlan struct {
	Actions     []RepairAction
	Unavailable []string // no currently reachable known copy: keep recovery hints
	Degraded    []string // fewer than four planned copies or an unresolved outage
}

func validRepairHash(h string) bool {
	b, e := hex.DecodeString(h)
	return e == nil && len(b) == sha256.Size && hex.EncodeToString(b) == h
}

// PlanRepairs plans ciphertext copies across the whole file, not one host pool
// per shard. At most ten distinct hosts may be referenced, including unavailable
// ones. This deliberately errs on the side of keeping old references; full pool
// migration requires an atomic lease revision in the future protocol. No writes,
// payments, deletion, or mutation of the caller's manifest occur here.
// The caller should supply only independently authenticated, funded candidates.
func PlanRepairs(shards []RepairShard, health map[string]RepairObservation, candidates []RepairCandidate, now time.Time) (RepairPlan, error) {
	var out RepairPlan
	if len(shards) == 0 || len(shards) > 1024 || len(candidates) > 128 || len(health) > 256 || now.IsZero() {
		return out, errors.New("invalid repair input bounds")
	}
	pool := map[string]bool{}
	hashes := map[string]bool{}
	for _, s := range shards {
		if !validRepairHash(s.Hash) || hashes[s.Hash] || len(s.Holders) < 1 || len(s.Holders) > MaxShardCopies {
			return out, errors.New("invalid repair shard")
		}
		hashes[s.Hash] = true
		seen := map[string]bool{}
		for _, id := range s.Holders {
			if id == "" || len(id) > 128 || seen[id] {
				return out, errors.New("invalid or duplicate holder")
			}
			seen[id] = true
			pool[id] = true
		}
	}
	if len(pool) > MaxUploadHosts {
		return out, errors.New("file exceeds host cap")
	}
	free := map[string]uint64{}
	for _, c := range candidates {
		if c.ID == "" || len(c.ID) > 128 {
			return out, errors.New("invalid repair candidate")
		}
		if _, ok := free[c.ID]; ok {
			return out, errors.New("duplicate repair candidate")
		}
		free[c.ID] = c.FreeSlots
	}
	// Stable priority: fewer reachable copies first; never copy from a stale
	// observation. Reachability is not integrity: the executor must hash-check.
	liveCount := func(s RepairShard) int {
		n := 0
		for _, id := range s.Holders {
			o := health[id]
			if o.fresh(now) && o.Reachable {
				n++
			}
		}
		return n
	}
	order := append([]RepairShard(nil), shards...)
	sort.SliceStable(order, func(i, j int) bool { return liveCount(order[i]) < liveCount(order[j]) })
	for _, s := range order {
		var live, replace []string
		seen := map[string]bool{}
		unresolved := false
		for _, id := range s.Holders {
			seen[id] = true
			o := health[id]
			if o.fresh(now) && o.Reachable {
				live = append(live, id)
			} else if o.fresh(now) && !o.Reachable && o.Misses >= RepairMisses {
				replace = append(replace, id)
			} else {
				unresolved = true
			}
		}
		if len(live) == 0 {
			out.Unavailable = append(out.Unavailable, s.Hash)
			out.Degraded = append(out.Degraded, s.Hash)
			continue
		}
		// Fill unallocated replica slots immediately; replace an acknowledged but
		// unreachable holder only after three consecutive minute-spaced misses.
		add := MaxShardCopies - len(s.Holders)
		done := 0
		for i := 0; i < add+len(replace); i++ {
			ids := make([]string, 0, len(free))
			for id, n := range free {
				o := health[id]
				if n > 0 && !seen[id] && o.fresh(now) && o.Reachable && (pool[id] || len(pool) < MaxUploadHosts) {
					ids = append(ids, id)
				}
			}
			if len(ids) == 0 {
				break
			}
			// Prefer an existing file-wide host, then capacity, then stable identity.
			sort.Slice(ids, func(i, j int) bool {
				a, b := ids[i], ids[j]
				if pool[a] != pool[b] {
					return pool[a]
				}
				if free[a] != free[b] {
					return free[a] > free[b]
				}
				return a < b
			})
			dest := ids[0]
			free[dest]--
			pool[dest] = true
			seen[dest] = true
			old := ""
			if i >= add {
				old = replace[i-add]
			}
			out.Actions = append(out.Actions, RepairAction{Hash: s.Hash, Source: live[0], Destination: dest, Replace: old, Critical: len(live) < RepairCriticalCopies})
			done++
		}
		if unresolved || done < add+len(replace) {
			out.Degraded = append(out.Degraded, s.Hash)
		}
	}
	return out, nil
}
