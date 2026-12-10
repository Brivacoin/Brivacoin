package policy

import "testing"

func TestAutomaticStoragePlan(t *testing.T) {
	for _, c := range []int{1, 2, 3, 4, 12, 128} {
		a := make([]uint64, c)
		for i := range a {
			a[i] = 1000
		}
		p, e := PlanStorage(716, a)
		if e != nil {
			t.Fatal(e)
		}
		used := map[int]int{}
		want := c
		if want > 4 {
			want = 4
		}
		for _, g := range p {
			if len(g) != want {
				t.Fatal("wrong redundancy", c, len(g))
			}
			seen := map[int]bool{}
			for _, i := range g {
				if i < 0 || i >= c || seen[i] {
					t.Fatal("duplicate host")
				}
				seen[i] = true
				used[i]++
			}
		}
		if len(used) > 10 {
			t.Fatal("more than ten hosts")
		}
		for i, n := range used {
			if uint64(n) > a[i] {
				t.Fatal("capacity exceeded")
			}
		}
	}
	if _, e := PlanStorage(3, []uint64{2}); e == nil {
		t.Fatal("accepted insufficient capacity")
	}
	if _, e := PlanStorage(1, nil); e == nil {
		t.Fatal("accepted zero hosts")
	}
	p, e := PlanStorage(3, []uint64{2, 1})
	if e != nil || len(p[0]) != 1 {
		t.Fatal("single-copy capacity fallback", e)
	}
}
