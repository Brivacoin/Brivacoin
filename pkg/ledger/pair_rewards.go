package ledger

import "errors"

const (
	// Whole decimal gigabytes, including occupied storage.
	MinimumPairBytes       uint64 = 10_000_000_000
	MaximumPairBytes       uint64 = 16_000_000_000_000
	pairReservationPercent        = 30
)

// Every occupied weight belongs to a reservation observed for the same host
// and slot. Both lists are strictly address-sorted. A quorum endorses the
// evidence for both lists before the ledger can accept either of them.
func (b Block) checkCapacityWeights() error {
	if !(Config{ChainID: b.ChainID}).PairNetwork() {
		if len(b.OccupiedHosts) != 0 {
			return errors.New("occupied weights require a pair network")
		}
		return nil
	}
	if err := validateWeights(b.OccupiedHosts, true); err != nil {
		return err
	}
	i := 0
	for _, r := range b.VerifiedHosts {
		if r.Bytes < MinimumPairBytes || r.Bytes > MaximumPairBytes || r.Bytes%1_000_000_000 != 0 {
			return errors.New("reservation must cover 10 to 16000 whole GB")
		}
		if i < len(b.OccupiedHosts) && b.OccupiedHosts[i].Address == r.Address {
			if b.OccupiedHosts[i].Bytes > r.Bytes {
				return errors.New("occupied weight exceeds verified capacity")
			}
			i++
		}
	}
	if i != len(b.OccupiedHosts) {
		return errors.New("occupied host lacks a verified reservation")
	}
	return nil
}

// When no one is hosting paid data, the whole budget follows reservations.
// Otherwise split the existing budget once, with all rounding dust going
// to the occupied pool. Each pool uses deterministic largest remainders.
func (b Block) proofShares(emission Amount) (map[string]Amount, error) {
	if len(b.OccupiedHosts) == 0 {
		return distribute(emission, b.VerifiedHosts)
	}
	base, _, err := percentCarry(emission, pairReservationPercent, 0)
	if err != nil {
		return nil, err
	}
	shares, err := distribute(base, b.VerifiedHosts)
	if err != nil {
		return nil, err
	}
	paid, err := distribute(emission-base, b.OccupiedHosts)
	if err != nil {
		return nil, err
	}
	for address, amount := range paid {
		shares[address] += amount
	}
	return shares, nil
}
