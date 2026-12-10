package ledger

import (
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"

	"brivacoin.local/ibr/pkg/policy"
)

// Amount is the smallest indivisible unit. Consensus never uses float64.
type Amount uint64

const (
	ProtocolVersion            = 6
	Ticker                     = "IBR"
	AtomsPerIBR         Amount = 100_000_000
	MaxSupply           Amount = Amount(policy.Supply)
	WelcomeBudget       Amount = Amount(policy.WelcomeBudget)
	ProofBudget         Amount = Amount(policy.ProofBudget)
	WelcomeAmount       Amount = Amount(policy.WelcomeAmount)
	Premine             Amount = 0
	HalvingDays         uint64 = 3650 // Ten protocol years, each exactly 365 days.
	HoursPerDay         uint64 = 24
	SlotsPerEpoch       uint64 = HalvingDays * HoursPerDay
	SecondsPerSlot      int64  = 3600
	EmissionEpochs      uint64 = policy.Epochs
	TerminalRewardSlots uint64 = EmissionEpochs * SlotsPerEpoch
	BurnPercent         uint64 = 10
)

// EpochBudget and HourlyEmission are the calendar-slot budget. Unused slots
// expire instead of accumulating. Welcome issuance is a separate bounded pool.
func EpochBudget(epoch uint64) Amount   { return Amount(policy.EpochBudget(epoch)) }
func HourlyEmission(slot uint64) Amount { return Amount(policy.Hourly(slot)) }

// DailyEmission is the sum of the scheduled 24 hourly ceilings.
func DailyEmission(day uint64) Amount {
	if day >= TerminalRewardSlots/HoursPerDay {
		return 0
	}
	var sum Amount
	for h := uint64(0); h < HoursPerDay; h++ {
		sum += HourlyEmission(day*HoursPerDay + h)
	}
	return sum
}

type FeeSplit struct {
	Hosts     Amount
	Burn      Amount
	BurnCarry uint8
}

// percentCarry implements floor((amount*percent+carry)/100) without overflow.
// Carries are consensus state in hundredths of an atom; each remains in 0..99.
func percentCarry(amount Amount, percent uint64, carry uint8) (Amount, uint8, error) {
	if amount > MaxSupply || percent > 100 || carry >= 100 {
		return 0, 0, errors.New("invalid percentage allocation")
	}
	remainder := uint64(amount%100)*percent + uint64(carry)
	share := Amount(uint64(amount/100)*percent + remainder/100)
	return share, uint8(remainder % 100), nil
}

// SplitStorageFee allocates the unburned payment to the contract's hosts.
// The fractional burn carry prevents splitting a payment from reducing the burn.
func SplitStorageFee(total Amount, burnCarry uint8) (FeeSplit, error) {
	burn, nextBurn, err := percentCarry(total, BurnPercent, burnCarry)
	if err != nil {
		return FeeSplit{}, err
	}
	return FeeSplit{Hosts: total - burn, Burn: burn, BurnCarry: nextBurn}, nil
}

func FormatAmount(amount Amount) string {
	return fmt.Sprintf("%d.%08d", amount/AtomsPerIBR, amount%AtomsPerIBR)
}

// ParseAmount accepts canonical nonnegative decimal IBR with up to 8 decimal
// places. Exponents, signs, whitespace and values above MaxSupply are rejected.
func ParseAmount(value string) (Amount, error) {
	if value == "" || len(value) > 32 || strings.TrimSpace(value) != value {
		return 0, errors.New("invalid IBR amount")
	}
	parts := strings.Split(value, ".")
	if len(parts) > 2 || parts[0] == "" {
		return 0, errors.New("invalid IBR amount")
	}
	for _, p := range parts {
		if p == "" {
			return 0, errors.New("invalid IBR amount")
		}
		for _, r := range p {
			if r < '0' || r > '9' {
				return 0, errors.New("amount must be decimal digits")
			}
		}
	}
	if len(parts[0]) > 1 && parts[0][0] == '0' {
		return 0, errors.New("amount has leading zeros")
	}
	whole, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil || whole > uint64(MaxSupply/AtomsPerIBR) {
		return 0, errors.New("amount exceeds supply cap")
	}
	var fraction uint64
	if len(parts) == 2 {
		if len(parts[1]) > 8 {
			return 0, errors.New("amount has more than 8 decimal places")
		}
		fraction, err = strconv.ParseUint(parts[1]+strings.Repeat("0", 8-len(parts[1])), 10, 64)
		if err != nil {
			return 0, err
		}
	}
	total := Amount(whole*uint64(AtomsPerIBR) + fraction)
	if total > MaxSupply {
		return 0, errors.New("amount exceeds supply cap")
	}
	return total, nil
}

func addAmount(a, b Amount) (Amount, error) {
	if a > MaxSupply || b > MaxSupply || b > MaxSupply-a {
		return 0, errors.New("amount overflow or supply cap exceeded")
	}
	return a + b, nil
}

// HostWeight counts ciphertext bytes covered by a validator attestation (or
// fee-recipient weights approved by the payer), not a host's claimed disk size.
type HostWeight struct {
	Address string `json:"address"`
	Bytes   uint64 `json:"bytes"`
}

// Distribute exposes consensus rounding for explorers and payout logs. It does
// not mint or move money. Weights must already be address-sorted and unique.
func Distribute(total Amount, weights []HostWeight) (map[string]Amount, error) {
	if total > MaxSupply {
		return nil, errors.New("distribution exceeds supply cap")
	}
	if err := validateWeights(weights, total == 0); err != nil {
		return nil, err
	}
	return distribute(total, weights)
}

// distribute uses exact wide arithmetic and largest remainders. Ties are broken
// by canonical address order, so every validator obtains identical atom totals.
func distribute(total Amount, weights []HostWeight) (map[string]Amount, error) {
	result := make(map[string]Amount, len(weights))
	if len(weights) == 0 {
		if total != 0 {
			return nil, errors.New("cannot distribute without eligible hosts")
		}
		return result, nil
	}
	denominator := new(big.Int)
	for _, w := range weights {
		denominator.Add(denominator, new(big.Int).SetUint64(w.Bytes))
	}
	if denominator.Sign() == 0 {
		return nil, errors.New("zero host weight")
	}
	type remainder struct {
		address string
		value   *big.Int
	}
	remainders := make([]remainder, 0, len(weights))
	var assigned Amount
	for _, w := range weights {
		numerator := new(big.Int).Mul(new(big.Int).SetUint64(uint64(total)), new(big.Int).SetUint64(w.Bytes))
		q, r := new(big.Int), new(big.Int)
		q.QuoRem(numerator, denominator, r)
		share := Amount(q.Uint64())
		result[w.Address] = share
		assigned += share
		remainders = append(remainders, remainder{w.Address, r})
	}
	sort.Slice(remainders, func(i, j int) bool {
		c := remainders[i].value.Cmp(remainders[j].value)
		if c == 0 {
			return remainders[i].address < remainders[j].address
		}
		return c > 0
	})
	for remaining := total - assigned; remaining > 0; remaining-- {
		result[remainders[int(total-assigned-remaining)].address]++
	}
	return result, nil
}
