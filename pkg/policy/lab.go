package policy

import "strings"

// Fast lab networks are explicitly distinct from normal devnets. Their coins,
// accelerated virtual hours and faucet grants must never enter another genesis.
const LabPrefix = "ibr-lab-"
const LabCyclePrefix = LabPrefix + "cycle-"

// Existing public-v1 chains retain their signed ten-IBR faucet history.
const legacyPublicBetaPrefix = LabPrefix + "public-v1-"
const PublicBetaPrefix = LabPrefix + "public-v2-"
const LabSecondsPerSlot int64 = 10
const PublicBetaSlotsPerHour uint64 = 3600 / uint64(LabSecondsPerSlot)
const LabSlotsPerEpoch uint64 = 12
const MonthHours = 30 * 24
const LabGrant uint64 = 10 * Atoms
const LabBudget uint64 = WelcomeBudget

func IsLab(chainID string) bool { return strings.HasPrefix(chainID, LabPrefix) }
func IsPublicBeta(chainID string) bool {
	return HasActivationBonus(chainID) || strings.HasPrefix(chainID, legacyPublicBetaPrefix)
}

// HasActivationBonus selects public chains with automatic one-IBR activation.
func HasActivationBonus(chainID string) bool { return strings.HasPrefix(chainID, PublicBetaPrefix) }
func IsCycleLab(chainID string) bool         { return strings.HasPrefix(chainID, LabCyclePrefix) }

func CanMintLab(issued, minted uint64) bool {
	return CanIssueGrant(issued, minted, LabBudget, LabGrant)
}

// MonthlyLeaseSlots keeps an ordinary WAN trial alive for 30 real days while
// ten-second blocks confirm. The explicit cycle profile accelerates expiry.
func MonthlyLeaseSlots(chainID string) uint64 {
	if IsLab(chainID) && !IsCycleLab(chainID) {
		return MonthHours * 3600 / uint64(LabSecondsPerSlot)
	}
	return MonthHours
}
