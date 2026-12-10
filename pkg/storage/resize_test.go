package storage

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"brivacoin.local/ibr/internal/localfs"
)

func TestAllocationLimitUsesDiskAndAdditionalFreeBytes(t *testing.T) {
	for _, c := range []struct {
		disk, free      uint64
		allocated, want int64
	}{
		{100, 90, 0, 50}, {100, 2, 40, 42}, {100, 5, 70, 50}, {10, 0, 0, 0}, {^uint64(0), ^uint64(0), MaxCapacity, MaxCapacity},
	} {
		if got := allocationLimit(c.disk, c.free, c.allocated); got != c.want {
			t.Fatalf("disk %d, free %d, reserved %d: got %d, want %d", c.disk, c.free, c.allocated, got, c.want)
		}
	}
}

func TestLiveResizePreservesSharedShardAndRejectsDataLoss(t *testing.T) {
	ctx := context.Background()
	v, path := testVault(t, 4)
	a, err := v.Put([]byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	hole, err := v.Put([]byte("hole"))
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("replica with multiple contracts")
	one, two := strings.Repeat("1", 64), strings.Repeat("2", 64)
	h, err := v.PutForLease(data, one)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v.PutForLease(data, two); err != nil {
		t.Fatal(err)
	}
	if err = v.Delete(hole); err != nil {
		t.Fatal(err)
	}
	if err = v.Resize(ctx, HeaderSize+slotSize); err == nil {
		t.Fatal("shrunk below occupied data")
	}
	wanted := int64(HeaderSize + 2*slotSize + 100)
	if err = v.Resize(ctx, wanted); err != nil {
		t.Fatal(err)
	}
	if v.Stats().Capacity != wanted || !v.Has(a) {
		t.Fatal("incorrect reservation or lost shard")
	}
	if _, err = v.Put([]byte("must be full")); !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
	if err = v.Close(); err != nil {
		t.Fatal(err)
	}
	v, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if got, e := v.Get(h); e != nil || !bytes.Equal(data, got) {
		t.Fatalf("corrupt moved payload: %q, %v", got, e)
	}
	if err = v.ReleaseLease(h, one); err != nil || !v.Has(h) {
		t.Fatalf("lost lease reference: %v", err)
	}
	if err = v.Resize(ctx, HeaderSize+4*slotSize); err != nil {
		t.Fatal(err)
	}
	if _, err = v.Put([]byte("new after resize")); err != nil {
		t.Fatal(err)
	}
	if err = v.ReleaseLease(h, two); err != nil || v.Has(h) {
		t.Fatalf("last lease release failed: %v", err)
	}
}

func TestRecoverPendingResize(t *testing.T) {
	for _, shrink := range []bool{false, true} {
		v, path := testVault(t, 3)
		h1, err := v.Put([]byte("first"))
		if err != nil {
			t.Fatal(err)
		}
		h2, err := v.Put([]byte("second"))
		if err != nil {
			t.Fatal(err)
		}
		if err = v.Delete(h1); err != nil {
			t.Fatal(err)
		}
		p := resizePlan{before: v.capacity, after: HeaderSize + 5*slotSize}
		want := v.capacity
		if shrink {
			p.after = HeaderSize + slotSize
			p.moves = []relocation{{from: 1, to: 0}}
			want = p.after
		}
		if err = localfs.AtomicWrite(path+".resize", p.marshal()); err != nil {
			t.Fatal(err)
		}
		if !shrink {
			if err = v.file.Truncate(v.capacity + slotSize); err != nil {
				t.Fatal(err)
			}
		}
		if err = v.Close(); err != nil {
			t.Fatal(err)
		}
		v, err = Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if v.Stats().Capacity != want || !v.Has(h2) {
			t.Fatalf("lost data after interrupted resize: %d", v.Stats().Capacity)
		}
		if _, err = os.Stat(path + ".resize"); !os.IsNotExist(err) {
			t.Fatalf("unexpected journal: %v", err)
		}
		if err = v.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

// An inbound store and a shrink can race. Either the store fits or it observes
// the smaller vault as full; a successful store must always remain readable.
func TestResizeWhileStoring(t *testing.T) {
	v, _ := testVault(t, 3)
	existing, err := v.Put([]byte("existing"))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		if err := v.Resize(context.Background(), HeaderSize+3*slotSize); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		done := make(chan error, 1)
		go func() { <-start; done <- v.Resize(context.Background(), HeaderSize+slotSize) }()
		close(start)
		hash, putErr := v.Put([]byte("another participant"))
		resizeErr := <-done
		if !v.Has(existing) {
			t.Fatal("lost previous shard")
		}
		if putErr == nil {
			if !v.Has(hash) || resizeErr == nil {
				t.Fatal("acknowledged an invalid shrink or lost a newly stored shard")
			}
			if err := v.Delete(hash); err != nil {
				t.Fatal(err)
			}
		} else if !errors.Is(putErr, ErrFull) || resizeErr != nil {
			t.Fatalf("store %v, resize %v", putErr, resizeErr)
		}
	}
}
