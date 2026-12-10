package ledger

import (
	"math"
	"math/big"
	"sort"
	"testing"
)

func TestExactProofBudgetAndWelcomePoolInsideCap(t *testing.T) {
	if Ticker != "IBR" || ProtocolVersion != 6 || Premine != 0 || MaxSupply != 75_000_000*AtomsPerIBR {
		t.Fatal("wrong v6 currency constants")
	}
	if HalvingDays != 3650 || SlotsPerEpoch != 87600 || EmissionEpochs != 15 {
		t.Fatal("wrong protocol halving schedule")
	}
	var lifetime Amount
	for epoch := uint64(0); epoch < EmissionEpochs; epoch++ {
		var sum Amount
		for h := uint64(0); h < SlotsPerEpoch; h++ {
			amount := HourlyEmission(epoch*SlotsPerEpoch + h)
			sum += amount
		}
		if sum != EpochBudget(epoch) {
			t.Fatalf("epoch %d did not issue its exact budget", epoch)
		}
		lifetime += sum
	}
	if lifetime+WelcomeBudget != MaxSupply || WelcomeBudget != 100_000*AtomsPerIBR || ProofBudget != 74_900_000*AtomsPerIBR {
		t.Fatal("full emission schedule does not match exact cap")
	}
	if HourlyEmission(TerminalRewardSlots) != 0 || HourlyEmission(math.MaxUint64) != 0 || EpochBudget(math.MaxUint64) != 0 {
		t.Fatal("emission after terminal index")
	}
}

func TestHourlyApportionmentAndDailyAverage(t *testing.T) {
	for _, index := range []uint64{0, 1, 23, SlotsPerEpoch - 1, SlotsPerEpoch, SlotsPerEpoch + 1, TerminalRewardSlots - 1} {
		budget := new(big.Int).SetUint64(uint64(EpochBudget(index / SlotsPerEpoch)))
		h := index % SlotsPerEpoch
		left := new(big.Int).Mul(new(big.Int).SetUint64(h), budget)
		left.Div(left, new(big.Int).SetUint64(SlotsPerEpoch))
		right := new(big.Int).Mul(new(big.Int).SetUint64(h+1), budget)
		right.Div(right, new(big.Int).SetUint64(SlotsPerEpoch))
		want := right.Sub(right, left).Uint64()
		if uint64(HourlyEmission(index)) != want {
			t.Fatalf("incorrect overflow-safe apportionment at %d", index)
		}
	}
	var firstEpoch Amount
	for day := uint64(0); day < HalvingDays; day++ {
		firstEpoch += DailyEmission(day)
	}
	if firstEpoch != EpochBudget(0) {
		t.Fatal("daily allocation drift")
	}
	if FormatAmount(DailyEmission(0)) != FormatAmount(EpochBudget(0)/Amount(HalvingDays)) {
		t.Fatalf("unexpected first protocol day: %s", FormatAmount(DailyEmission(0)))
	}
	if DailyEmission(math.MaxUint64) != 0 {
		t.Fatal("protocol day overflow")
	}
}

func TestStorageFeeSplitAndBurnRounding(t *testing.T) {
	split, err := SplitStorageFee(100*AtomsPerIBR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if split.Burn != 10*AtomsPerIBR || split.Hosts != 90*AtomsPerIBR || split.BurnCarry != 0 {
		t.Fatal("100 IBR must yield 10 IBR burned and 90 IBR paid to hosts")
	}
	// Splitting 10,000 atoms into one-atom payments must give the same totals and
	// carry state as one payment, including burn.
	whole, err := SplitStorageFee(10000, 0)
	if err != nil {
		t.Fatal(err)
	}
	var h, b Amount
	var burnCarry uint8
	for i := 0; i < 10000; i++ {
		part, err := SplitStorageFee(1, burnCarry)
		if err != nil {
			t.Fatal(err)
		}
		h += part.Hosts
		b += part.Burn
		burnCarry = part.BurnCarry
	}
	if h != whole.Hosts || b != whole.Burn || burnCarry != whole.BurnCarry {
		t.Fatal("splitting tiny payments evaded a consensus share")
	}
	for _, amount := range []Amount{0, 1, 2, 9, 10, 99, 100, 101, MaxSupply} {
		for _, carry := range []uint8{0, 1, 90, 99} {
			s, err := SplitStorageFee(amount, carry)
			if err != nil {
				t.Fatal(err)
			}
			if s.Hosts+s.Burn != amount || s.BurnCarry >= 100 {
				t.Fatal("fee conservation/carry bounds failed")
			}
		}
	}
	if _, err := SplitStorageFee(1, 100); err == nil {
		t.Fatal("invalid burn carry accepted")
	}
	if _, err := SplitStorageFee(Amount(math.MaxUint64), 0); err == nil {
		t.Fatal("percentage overflow accepted")
	}
	if _, err := addAmount(MaxSupply, 1); err == nil {
		t.Fatal("cap overflow accepted")
	}
	if _, err := addAmount(Amount(math.MaxUint64), 1); err == nil {
		t.Fatal("unsigned wrap accepted")
	}
}

func TestDecimalAmountParsing(t *testing.T) {
	for _, value := range []Amount{0, 1, AtomsPerIBR, MaxSupply} {
		parsed, err := ParseAmount(FormatAmount(value))
		if err != nil || parsed != value {
			t.Fatalf("roundtrip %d failed: %v", value, err)
		}
	}
	for _, bad := range []string{"", "-1", "+1", "1e3", " 1", "1 ", ".5", "1.", "00.1", "1.000000001", "75000000.00000001", "100000000", "18446744073709551615", "NaN", "1..2"} {
		if _, err := ParseAmount(bad); err == nil {
			t.Fatalf("invalid amount %q accepted", bad)
		}
	}
	if a, err := ParseAmount("0.5"); err != nil || a != AtomsPerIBR/2 {
		t.Fatal("fraction conversion failed")
	}
}

func TestLargestRemainderDistribution(t *testing.T) {
	weights := []HostWeight{{Address: "a", Bytes: 1}, {Address: "b", Bytes: 1}, {Address: "c", Bytes: 1}}
	shares, err := distribute(10, weights)
	if err != nil {
		t.Fatal(err)
	}
	if shares["a"] != 4 || shares["b"] != 3 || shares["c"] != 3 {
		t.Fatal("remainder not assigned deterministically")
	}
	sort.Slice(weights, func(i, j int) bool { return weights[i].Address > weights[j].Address })
	other, err := distribute(10, weights)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range shares {
		if other[k] != v {
			t.Fatal("iteration order affected distribution")
		}
	}
	large := []HostWeight{{Address: "a", Bytes: 1 << 60}, {Address: "b", Bytes: 1<<60 - 1}}
	shares, err = distribute(MaxSupply, large)
	if err != nil {
		t.Fatal(err)
	}
	if shares["a"]+shares["b"] != MaxSupply {
		t.Fatal("wide multiplication overflowed")
	}
}
