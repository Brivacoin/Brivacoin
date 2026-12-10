package policy

import "testing"

func TestPricing(t *testing.T) {
	for n, want := range map[uint64]uint64{0: 1, 1: 1, 2000: 1, 2001: 2, 20_000_000_000: 10_000_000, 100_000_000_000: 50_000_000, 1_000_000_000_000: 500_000_000} {
		got, e := StoragePrice(n)
		if e != nil || got != want {
			t.Fatalf("storage %d: %d %v", n, got, e)
		}
	}
	if _, e := StoragePrice(MaxFileBytes + 1); e == nil {
		t.Fatal("oversized file accepted")
	}
	for n, want := range map[uint64]uint64{1: 10001, 100: 10001, 101: 10002, 1_000_000: 20000, MaxParcelWire: 680000} {
		got, e := ParcelFee(n)
		if e != nil || got != want {
			t.Fatalf("parcel %d: %d %v", n, got, e)
		}
	}
	for _, n := range []uint64{0, MaxParcelWire + 1, ^uint64(0)} {
		if _, e := ParcelFee(n); e == nil {
			t.Fatal("invalid size accepted")
		}
	}
}
