package policy

import (
	"crypto/rand"
	"errors"
	"math/big"
)

// RecoveryData is the number of independent encrypted records needed per
// stripe. At most ten hosts and three parity records are supported.
func RecoveryData(hosts int) int {
	if hosts < 3 || hosts > MaxUploadHosts {
		return 0
	}
	return hosts - hosts/3
}

// RecoveryLayout fixes the wire layout from the logical size and the chosen
// number of holders. All stripes use distinct holders for every position.
// Even the last stripe fits the existing fixed-size storage slots.
func RecoveryLayout(size int64, hosts, chunk int) (stripes, data int) {
	k := RecoveryData(hosts)
	if k == 0 || chunk <= 0 || size < int64(k) || size > MaxUploadBytes {
		return 0, 0
	}
	stripes = 1 + int((size-1)/int64(chunk)/int64(k))
	return stripes, k
}

// RecoveryPieceBytes includes a GCM tag on each data shard. Parity covers
// ciphertext including its tag, zero-extended to the longest row in a stripe.
func RecoveryPieceBytes(size int64, hosts, stripes, data, index int) int {
	row := (index / hosts) * data
	if index%hosts < data {
		row += index % hosts
	}
	records := int64(stripes * data)
	extra := 0
	if int64(row) < size%records {
		extra = 1
	}
	return int(size/records) + extra + 16
}

// RecoveryPlan chooses the widest feasible set. The upload pool has already
// filtered duplicate providers. A random permutation breaks capacity ties.
// A nil plan tells the caller to retain its ordinary encrypted placement.
func RecoveryPlan(size int64, chunk int, available []uint64) ([][]int, int, error) {
	if len(available) > 128 {
		return nil, 0, errors.New("too many storage hosts")
	}
	for n := min(len(available), MaxUploadHosts); n >= 3; n-- {
		stripes, _ := RecoveryLayout(size, n, chunk)
		if stripes == 0 {
			continue
		}
		var eligible []int
		for i, v := range available {
			if v >= uint64(stripes) {
				eligible = append(eligible, i)
			}
		}
		if len(eligible) < n {
			continue
		}
		for i := 0; i < n; i++ {
			j, e := rand.Int(rand.Reader, big.NewInt(int64(len(eligible)-i)))
			if e != nil {
				return nil, 0, e
			}
			pos := i + int(j.Int64())
			eligible[i], eligible[pos] = eligible[pos], eligible[i]
		}
		plan := make([][]int, 0, n*stripes)
		for range stripes {
			for _, i := range eligible[:n] {
				plan = append(plan, []int{i})
			}
		}
		return plan, n, nil
	}
	return nil, 0, nil
}
