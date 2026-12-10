package policy

import "testing"

func TestPuzzleRecoveryPlacement(t *testing.T) {
	for n, k := range map[int]int{3: 2, 5: 4, 10: 7} {
		caps := make([]uint64, n)
		for i := range caps {
			caps[i] = 1000
		}
		plan, width, e := RecoveryPlan(MaxUploadBytes, 4194304-16, caps)
		if e != nil || width != n || RecoveryData(n) != k {
			t.Fatal(n, e, width)
		}
		seen := map[int]bool{}
		for i, row := range plan {
			if len(row) != 1 || plan[i%n][0] != row[0] {
				t.Fatal("placement changed")
			}
			seen[row[0]] = true
		}
		if len(seen) != n || len(plan)%n != 0 {
			t.Fatal("incomplete layout")
		}
	}
	for _, caps := range [][]uint64{{9}, {9, 9}, {2, 2, 1}} {
		if p, n, e := RecoveryPlan(400, 100, caps); e != nil || p != nil || n != 0 {
			t.Fatal("expected non-redundant fallback")
		}
	}
}
