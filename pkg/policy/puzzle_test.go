package policy

import (
	"slices"
	"testing"
)

func TestPuzzlePlanOneToTen(t *testing.T) {
	for n := 1; n <= 15; n++ {
		caps := make([]uint64, n)
		for i := range caps {
			caps[i] = 1000
		}
		for _, base := range []int{1, 2, 7, 9, 10, 11, 715, 716} {
			plan, err := PlanPuzzle(base, caps)
			if err != nil {
				t.Fatal(err)
			}
			hosts := min(n, MaxUploadHosts)
			if len(plan) < base || len(plan) >= base+MaxUploadHosts || len(plan)%hosts != 0 {
				t.Fatalf("%d holders, %d records, got %d", hosts, base, len(plan))
			}
			used := make(map[int]int)
			for _, row := range plan {
				if len(row) != 1 || row[0] < 0 || row[0] >= n {
					t.Fatal(row)
				}
				used[row[0]]++
			}
			if len(used) != hosts {
				t.Fatal("missing host", used)
			}
			for _, records := range used {
				if records != len(plan)/hosts {
					t.Fatal("uneven", used)
				}
			}
		}
	}
}

func TestPuzzlePlanConstrainedPool(t *testing.T) {
	caps := []uint64{0, 2, 1, 4}
	plan, err := PlanPuzzle(7, caps)
	if err != nil {
		t.Fatal(err)
	}
	used := make([]uint64, len(caps))
	for _, row := range plan {
		used[row[0]]++
	}
	if !slices.Equal(used, caps) {
		t.Fatal(used)
	}
	if _, err = PlanPuzzle(8, caps); err == nil {
		t.Fatal("overbooking")
	}
	if _, err = PlanPuzzle(1, nil); err == nil {
		t.Fatal("empty pool")
	}
}
