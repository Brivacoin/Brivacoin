package app

import (
	"context"
	"testing"
	"time"
)

func TestRouteTargetAndBoundedWindow(t *testing.T) {
	var b bulkManager
	f, end := b.startFlow("file", "upload", 100_000_000, 1_000_000)
	now := f.start
	f.sample(now.Add(time.Second), 10_000_000)
	v := b.snapshots()["file"]
	if v.Target != 10_000_000 || v.Rate != 10_000_000 || v.Bytes != 11_000_000 {
		t.Fatal(v)
	}
	f.sample(now.Add(2*time.Second), 7_000_000)
	before := f.window()
	f.sample(now.Add(3*time.Second), 2_000_000)
	if f.window() >= before || f.window() < 4 {
		t.Fatal("congestion did not reduce the probe window")
	}
	before = f.window()
	f.sample(now.Add(4*time.Second), 10_000_000)
	if f.window() <= before || f.window() > maxBulk || f.Target != 10_000_000 {
		t.Fatal("route recovery did not probe for more throughput")
	}
	for range maxBulk {
		if err := f.acquire(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	second, finish := b.startFlow("other", "upload", 1, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if second.acquire(ctx) == nil {
		t.Fatal("two transfers exceeded the shared upload window")
	}
	finish()
	for range maxBulk {
		f.release()
	}
	end()
	if len(b.snapshots()) != 0 {
		t.Fatal("completed transfer remained active")
	}
}
