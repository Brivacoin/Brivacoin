// Package policy contains deterministic issuance and privacy-minimized network limits.
package policy

import "errors"

// UpfrontEconomyVersion opts a fresh genesis into the one-time storage tariff.
const UpfrontEconomyVersion uint8 = 1

// DualEconomyVersion lets a new network offer both terms per document.
const DualEconomyVersion uint8 = 2

// HourlyDualVersion retains per-file terms and credits verified rounds at hour close.
const HourlyDualVersion uint8 = 3

const (
	Atoms         uint64 = 100_000_000
	Supply        uint64 = 75_000_000 * Atoms
	WelcomeBudget uint64 = 100_000 * Atoms
	ProofBudget   uint64 = Supply - WelcomeBudget
	EpochHours    uint64 = 10 * 365 * 24
	Epochs        uint64 = 15
	EndHour       uint64 = EpochHours * Epochs
	WelcomeAmount uint64 = Atoms
)

// EpochBudget apportions the fixed reward pool over 15 weights, from 2^14 to 1.
// Cumulative floors assign all atoms, including the remainder in the last epoch.
func EpochBudget(epoch uint64) uint64 {
	if epoch >= Epochs {
		return 0
	}
	const firstPower = uint64(1) << Epochs
	const totalWeight = firstPower - 1
	before := firstPower - (firstPower >> epoch)
	after := firstPower - (firstPower >> (epoch + 1))
	// Divide before multiplying to keep every intermediate within uint64.
	cumulative := func(weight uint64) uint64 {
		return (ProofBudget/totalWeight)*weight + (ProofBudget%totalWeight)*weight/totalWeight
	}
	return cumulative(after) - cumulative(before)
}

const (
	// A paid direct parcel is bounded before allocation and decoding.
	MaxParcelWire       uint64 = 67_000_000
	MaxAttachmentBytes         = 50_000_000
	MaxUploadBytes             = 3_000_000_000
	MaxUploadHosts             = 10
	MaxShardCopies             = 4
	StorageBytesPerAtom uint64 = 2000
	ParcelBaseAtoms     uint64 = 10_000
	ParcelBytesPerAtom  uint64 = 100
	MaxFileBytes        uint64 = 2 << 40
)

// StoragePrice returns atoms for 0.50 IBR per 100 decimal GB per 30 days.
// One atom covers 2,000 bytes; round upward and require at least one atom.
func StoragePrice(size uint64) (uint64, error) {
	if size > MaxFileBytes {
		return 0, errors.New("file exceeds supported size")
	}
	if size == 0 {
		return 1, nil
	}
	return (size + StorageBytesPerAtom - 1) / StorageBytesPerAtom, nil
}

// ParcelFee is a small protocol burn: 0.0001 IBR plus 0.0001 per
// decimal MB of serialized encrypted envelope, rounded up to an atom.
// No sender-chosen fee, exchange rate, or recipient can bypass the charge.
func ParcelFee(size uint64) (uint64, error) {
	if size == 0 || size > MaxParcelWire {
		return 0, errors.New("parcel wire size outside limits")
	}
	return ParcelBaseAtoms + (size+ParcelBytesPerAtom-1)/ParcelBytesPerAtom, nil
}

func Hourly(slot uint64) uint64 {
	return slotAmount(slot, EpochHours)
}

// LabHourly uses the same supply and rounding rules on a short test calendar.
func LabHourly(slot uint64) uint64 {
	return slotAmount(slot, LabSlotsPerEpoch)
}

func slotAmount(slot, epochSlots uint64) uint64 {
	if slot >= Epochs*epochSlots {
		return 0
	}
	budget := EpochBudget(slot / epochSlots)
	h := slot % epochSlots
	q, r := budget/epochSlots, budget%epochSlots
	return q + (h+1)*r/epochSlots - h*r/epochSlots
}

// CanMintWelcome is the arithmetic limit on a fixed one-IBR grant.
// Check both lifetime and the disjoint welcome pool; spending or burning does not reset either.
func CanMintWelcome(welcomeIssued, lifetimeMinted uint64) bool {
	return CanIssueGrant(welcomeIssued, lifetimeMinted, WelcomeBudget, WelcomeAmount)
}


// CanIssueGrant enforces both monetary ceilings before subtracting or adding,
// independently of circulating supply and the number of funded accounts.
func CanIssueGrant(issued, minted, budget, grant uint64) bool {
	return grant > 0 && budget <= WelcomeBudget && grant <= budget &&
		issued <= budget-grant && minted <= Supply-grant && issued <= minted
}
