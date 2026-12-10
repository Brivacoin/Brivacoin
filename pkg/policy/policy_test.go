package policy

import (
	"math"
	"math/big"
	"testing"
)

func TestExact150YearIssuance(t *testing.T) {
	if EndHour != 150*365*24 || Hourly(EndHour-1) == 0 {
		t.Fatalf("expected rewards through hour %d, got horizon %d", 150*365*24-1, EndHour)
	}
	var sum uint64
	for e := uint64(0); e < Epochs; e++ {
		var part uint64
		for h := uint64(0); h < EpochHours; h++ {
			part += Hourly(e*EpochHours + h)
		}
		if part != EpochBudget(e) {
			t.Fatal("epoch drift")
		}
		sum += part
	}
	if sum != ProofBudget || sum+WelcomeBudget != Supply || WelcomeBudget/WelcomeAmount != 100_000 || ProofBudget != 74_900_000*Atoms {
		t.Fatal("supply mismatch")
	}
	if Hourly(EndHour) != 0 || Hourly(math.MaxUint64) != 0 || EpochBudget(math.MaxUint64) != 0 {
		t.Fatal("post-term issuance")
	}
}

func TestEpochsMatchExactGeometricWeights(t *testing.T) {
	const denominator = (1 << 15) - 1
	total := new(big.Int).SetUint64(ProofBudget)
	checked := uint64(0)
	for epoch := uint64(0); epoch < 15; epoch++ {
		checked += EpochBudget(epoch)
		weight := uint64(1 << 15) - (uint64(1 << 15) >> (epoch + 1))
		exact := new(big.Int).Mul(total, new(big.Int).SetUint64(weight))
		exact.Quo(exact, big.NewInt(denominator))
		if checked != exact.Uint64() {
			t.Fatalf("epoch %d cumulative atoms %d, expected %s", epoch, checked, exact)
		}
	}
}

func TestWelcomePoolBoundary(t *testing.T) {
	if !CanMintWelcome(0, 0) || !CanMintWelcome(WelcomeBudget-WelcomeAmount, Supply-WelcomeAmount) {
		t.Fatal("valid first or last grant rejected")
	}
	for _, c := range [][2]uint64{{WelcomeBudget, WelcomeBudget}, {WelcomeBudget - WelcomeAmount + 1, WelcomeBudget}, {0, Supply}, {0, Supply - WelcomeAmount + 1}, {math.MaxUint64, math.MaxUint64}, {WelcomeAmount, 0}} {
		if CanMintWelcome(c[0], c[1]) {
			t.Fatalf("invalid grant allowed: %v", c)
		}
	}
}
