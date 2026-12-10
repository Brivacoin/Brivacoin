package policy

import "testing"

func TestLabBudgetAndCalendar(t *testing.T) {
	if !IsLab("ibr-lab-test") || IsLab("ibr-dev-test") || IsLab("ibr-mainnet") {
		t.Fatal("lab namespace not isolated")
	}
	if LabGrant != 10*Atoms || LabBudget != 100_000*Atoms || LabSecondsPerSlot != 10 {
		t.Fatal("lab policy mismatch")
	}
	var issued uint64
	for i := 0; i < 10_000; i++ {
		if !CanMintLab(issued, issued) {
			t.Fatal("premature cap")
		}
		issued += LabGrant
	}
	if CanMintLab(issued, issued) || CanMintLab(0, Supply) || CanMintLab(LabGrant, 0) {
		t.Fatal("lab cap or conservation bypass")
	}
	var minted uint64
	for slot := uint64(0); slot < LabSlotsPerEpoch*Epochs; slot++ {
		minted += LabHourly(slot)
	}
	if minted != ProofBudget || LabHourly(LabSlotsPerEpoch*Epochs) != 0 || LabHourly(LabSlotsPerEpoch) >= LabHourly(0) {
		t.Fatal("accelerated halving or terminal cap mismatch")
	}
}

func TestMonthlyLeaseFitsWANAndKeepsExplicitExpiryTest(t *testing.T) {
	for _, tc := range []struct {
		chainID string
		secondsPerSlot uint64
		wantSeconds uint64
	}{
		{"ibr-standard", 3600, 30*24*3600},
		{"ibr-lab-threepc", uint64(LabSecondsPerSlot), 30*24*3600},
		{"ibr-lab-cycle-clock", uint64(LabSecondsPerSlot), 2*3600},
	} {
		if got := MonthlyLeaseSlots(tc.chainID) * tc.secondsPerSlot; got != tc.wantSeconds {
			t.Fatalf("%s monthly lease lasts %d seconds, wanted %d", tc.chainID, got, tc.wantSeconds)
		}
	}
}
