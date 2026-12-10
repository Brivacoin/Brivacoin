package policy

import (
	"crypto/rand"
	"errors"
	"math/big"
)

// PlanPuzzle allocates one holder per encrypted record, across a random pool of
// up to ten verified peers. Choose full stripes when there are sufficient slots.
// Otherwise use each usable peer once, then share the rest round-robin, skipping
// full holders. The owner pays for the original bytes, never extra copies.
func PlanPuzzle(minRecords int, available []uint64) ([][]int, error) {
	if minRecords < 1 || minRecords > 1024 || len(available) > 128 {
		return nil, errors.New("invalid puzzle placement bounds")
	}
	var pool []int
	for i, count := range available {
		if count > 0 {
			pool = append(pool, i)
		}
	}
	for i := len(pool) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return nil, err
		}
		pool[i], pool[j.Int64()] = pool[j.Int64()], pool[i]
	}
	if len(pool) == 0 {
		return nil, errors.New("no online storage host")
	}
	if len(pool) > MaxUploadHosts {
		pool = pool[:MaxUploadHosts]
	}
	stripes := (minRecords + len(pool) - 1) / len(pool)
	records := stripes * len(pool)
	for _, i := range pool {
		if available[i] < uint64(stripes) {
			records = max(minRecords, len(pool))
			break
		}
	}
	free := append([]uint64(nil), available...)
	plan := make([][]int, 0, records)
	for len(plan) < records {
		before := len(plan)
		for _, i := range pool {
			if free[i] == 0 {
				continue
			}
			plan = append(plan, []int{i})
			free[i]--
			if len(plan) == records {
				break
			}
		}
		if len(plan) == before {
			return nil, errors.New("insufficient storage for every puzzle piece")
		}
	}
	return plan, nil
}
