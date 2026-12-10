package policy_test

import (
	"brivacoin.local/ibr/pkg/policy"
	"testing"
)

func TestPreviewLaunchMonetaryLimits(t *testing.T) {
	const unit = uint64(100_000_000)
	const cap = 75_000_000 * unit
	const welcome = 100_000 * unit
	if policy.Atoms != unit || policy.WelcomeAmount != unit || policy.WelcomeBudget != welcome || policy.Supply != cap || policy.ProofBudget != cap-welcome {
		t.Fatal("unexpected IBR supply or bonus parameters")
	}
	var paid uint64
	for i := 0; i < 100_000; i++ {
		if !policy.CanMintWelcome(paid, paid) {
			t.Fatalf("early stop at grant %d", i+1)
		}
		paid += policy.WelcomeAmount
		if i == 0 && (cap-paid != 74_999_999*unit || welcome-paid != 99_999*unit) {
			t.Fatal("first grant did not decrement both counters")
		}
	}
	if policy.CanMintWelcome(paid, paid) || policy.CanMintWelcome(0, cap) {
		t.Fatal("grant exceeds approved budget")
	}
	if policy.Hourly(0) == 0 {
		t.Fatal("no initial scheduled reward")
	}
	for h := uint64(0); h < policy.EndHour; h++ {
		amount := policy.Hourly(h)
		if amount > cap-paid {
			t.Fatalf("supply exceeded at hour %d", h)
		}
		paid += amount
	}
	if paid != cap || policy.Hourly(policy.EndHour) != 0 {
		t.Fatalf("scheduled lifetime amount mismatch: %d", paid)
	}
}
