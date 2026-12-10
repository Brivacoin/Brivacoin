package app

import (
	"testing"
	"time"
)

func TestLaunchClock(t *testing.T) {
	const start = 1800000000
	for _, x := range []struct {
		offset int64
		n      uint64
		active bool
	}{{-1, 0, false}, {0, 0, true}, {299, 0, true}, {300, 0, false}, {3599, 0, false}, {3600, 1, true}, {31536000, 8760, true}} {
		n, ok := launchWindow(start, time.Unix(start+x.offset, 0))
		if ok != x.active || n != x.n {
			t.Fatal(x, n, ok)
		}
	}
}
