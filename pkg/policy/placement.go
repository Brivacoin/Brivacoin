package policy

import (
	"crypto/rand"
	"errors"
	"math/big"
	"sort"
)

// PlanStorage selects at most ten randomly ordered eligible peers for a file.
// Each shard is copied to up to four distinct hosts; it falls back to fewer
// copies only if the selected hosts lack enough advertised free slots. The
// host must still enforce capacity and the funded lease at the time of write.
// Indices in the result refer to the caller's authenticated candidate list.
func PlanStorage(shards int, available []uint64) ([][]int, error) {
	if shards < 1 || shards > 1024 || len(available) > 128 {
		return nil, errors.New("invalid placement bounds")
	}
	type host struct {
		idx  int
		free uint64
	}
	var pool []host
	for i, c := range available {
		if c > 0 {
			pool = append(pool, host{i, c})
		}
	}
	shuffle := func(h []host) error {
		for i := len(h) - 1; i > 0; i-- {
			j, e := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
			if e != nil {
				return e
			}
			h[i], h[j.Int64()] = h[j.Int64()], h[i]
		}
		return nil
	}
	if err := shuffle(pool); err != nil {
		return nil, err
	}
	if len(pool) > MaxUploadHosts {
		pool = pool[:MaxUploadHosts]
	}
	max := MaxShardCopies
	if len(pool) < max {
		max = len(pool)
	}
	for copies := max; copies >= 1; copies-- {
		free := append([]host(nil), pool...)
		plan := make([][]int, shards)
		ok := true
		for i := 0; i < shards; i++ {
			// Random tie-breaking among the most available hosts prevents
			// early concentration and preserves capacity for future shards.
			if err := shuffle(free); err != nil {
				return nil, err
			}
			sort.SliceStable(free, func(a, b int) bool { return free[a].free > free[b].free })
			if free[copies-1].free == 0 {
				ok = false
				break
			}
			for j := 0; j < copies; j++ {
				plan[i] = append(plan[i], free[j].idx)
				free[j].free--
			}
		}
		if ok {
			return plan, nil
		}
	}
	return nil, errors.New("no remote storage capacity for every shard; try again when a host is online")
}
