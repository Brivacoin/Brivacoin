package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
)

func testVault(t *testing.T, slots int) (*Vault, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vault.dat")
	v, err := Create(path, HeaderSize+int64(slots)*slotSize+37)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	return v, path
}

func TestVaultFixedAllocationRoundTripReopen(t *testing.T) {
	v, path := testVault(t, 2)
	data := bytes.Repeat([]byte("opaque-ciphertext"), 117)
	hash, err := v.Put(data)
	if err != nil {
		t.Fatal(err)
	}
	if !v.Has(hash) {
		t.Fatal("stored shard missing")
	}
	got, err := v.Get(hash)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("read failed: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	stats := v.Stats()
	if info.Size() != stats.Capacity || stats.Usable != 2*ShardSize || stats.Used != int64(len(data)) || stats.Shards != 1 {
		t.Fatalf("incorrect stats: %+v", stats)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("unsafe mode: %v", info.Mode())
	}
	if err = v.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	got, err = reopened.Get(hash)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("reopened shard differs: %v", err)
	}
	if got := reopened.Stats(); got.Used != stats.Used || got.Capacity != stats.Capacity {
		t.Fatalf("reopen stats: %+v", got)
	}
}

func TestVaultDuplicateCapacityAndReuse(t *testing.T) {
	v, _ := testVault(t, 2)
	a, err := v.Put([]byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	a2, err := v.Put([]byte("a"))
	if err != nil || a != a2 || v.Stats().Shards != 1 {
		t.Fatal("deduplication failed")
	}
	_, err = v.Put([]byte("b"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v.Put([]byte("c")); !errors.Is(err, ErrFull) {
		t.Fatalf("expected capacity failure, got %v", err)
	}
	if err = v.Delete(a); err != nil {
		t.Fatal(err)
	}
	if v.Has(a) {
		t.Fatal("deleted shard remains indexed")
	}
	if _, err = v.Get(a); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected missing: %v", err)
	}
	if _, err = v.Put([]byte("c")); err != nil {
		t.Fatal(err)
	}
	if v.Stats().Shards != 2 {
		t.Fatal("reused slot missing")
	}
}

func TestVaultRejectsInvalidSizesAndPaths(t *testing.T) {
	for _, capacity := range []int64{-1, 0, MinCapacity - 1, MaxCapacity + 1, 1 << 62} {
		if _, err := Create(filepath.Join(t.TempDir(), "vault.dat"), capacity); err == nil {
			t.Fatalf("accepted %d bytes", capacity)
		}
	}
	v, path := testVault(t, 1)
	if _, err := Create(path, MinCapacity); err == nil {
		t.Fatal("overwrote existing vault")
	}
	for _, data := range [][]byte{nil, {}, make([]byte, ShardSize+1)} {
		if _, err := v.Put(data); err == nil {
			t.Fatal("accepted invalid shard size")
		}
	}
	for _, hash := range []string{"../outside", "", string(bytes.Repeat([]byte("A"), 64)), "folder/file"} {
		if _, err := v.Get(hash); err == nil {
			t.Fatal("accepted path-like hash")
		}
		if v.Has(hash) {
			t.Fatal("path-like hash exists")
		}
		if err := v.Delete(hash); err == nil {
			t.Fatal("accepted invalid delete hash")
		}
	}
}

func TestVaultExclusiveLockAndSymlink(t *testing.T) {
	v, path := testVault(t, 1)
	if other, err := Open(path); err == nil {
		other.Close()
		t.Fatal("same vault opened by a competing writer")
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "vault-link.dat")
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if other, err := Open(link); err == nil {
		other.Close()
		t.Fatal("accepted symlink vault")
	}
}

func TestVaultDetectsPayloadCorruption(t *testing.T) {
	v, path := testVault(t, 1)
	h, err := v.Put([]byte("encrypted-shard"))
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteAt([]byte{255}, HeaderSize+2*metadataSize); err != nil {
		t.Fatal(err)
	}
	f.Close()
	v, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if _, err = v.Get(h); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("corrupt payload accepted: %v", err)
	}
	if _, err = v.Put([]byte("encrypted-shard")); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("corrupt existing shard acknowledged: %v", err)
	}
}

func TestVaultRecoversTornMetadataGeneration(t *testing.T) {
	v, path := testVault(t, 1)
	h, err := v.Put([]byte("old"))
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Delete(h); err != nil {
		t.Fatal(err)
	}
	if err = v.Close(); err != nil {
		t.Fatal(err)
	}
	// Simulate loss of power after new payload write and a torn generation 3.
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("new")
	sum := sha256.Sum256(data)
	if _, err = f.WriteAt(data, HeaderSize+2*metadataSize); err != nil {
		t.Fatal(err)
	}
	encoded := encodeRecord(record{generation: 3, active: true, length: 3, hash: sum})
	if _, err = f.WriteAt(encoded[:35], HeaderSize+metadataSize); err != nil {
		t.Fatal(err)
	}
	f.Sync()
	f.Close()
	v, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	if v.Stats().Shards != 0 || v.Stats().RecoveredMetadata != 1 {
		t.Fatalf("torn record became visible: %+v", v.Stats())
	}
	if v.Has(hex.EncodeToString(sum[:])) {
		t.Fatal("uncommitted data visible")
	}
	if _, err = v.Put(data); err != nil {
		t.Fatal(err)
	}
}

func TestVaultCorruptHeaderAndTruncationRejected(t *testing.T) {
	for _, mode := range []string{"header", "truncate", "metadata"} {
		t.Run(mode, func(t *testing.T) {
			v, path := testVault(t, 1)
			v.Close()
			f, err := os.OpenFile(path, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "header":
				_, err = f.WriteAt([]byte{0}, 0)
			case "truncate":
				err = f.Truncate(100)
			case "metadata":
				_, err = f.WriteAt(bytes.Repeat([]byte{255}, 2*metadataSize), HeaderSize)
			}
			if err != nil {
				t.Fatal(err)
			}
			f.Close()
			if v, err = Open(path); err == nil {
				v.Close()
				t.Fatal("corrupt vault accepted")
			}
		})
	}
}

func TestVaultConcurrentDedupAndClose(t *testing.T) {
	v, _ := testVault(t, 1)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h, err := v.Put([]byte("same-ciphertext"))
			if err != nil {
				t.Error(err)
				return
			}
			if _, err = v.Get(h); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if v.Stats().Shards != 1 {
		t.Fatal("concurrent dedup produced duplicates")
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Put([]byte("later")); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed vault writable: %v", err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestCancelledAllocationDoesNotLeaveFile(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	path := filepath.Join(t.TempDir(), "vault.dat")
	if _, err := CreateContext(ctx, path, MinCapacity); !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected cancellation result: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("cancelled allocation left a container")
	}
}

func TestIBRVaultRejectsLegacyTickerHeader(t *testing.T) {
	v, path := testVault(t, 1)
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	header := make([]byte, HeaderSize)
	if _, err := f.ReadAt(header, 0); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if string(header[:8]) != "IBRVLT02" {
		f.Close()
		t.Fatal("unexpected IBR vault format")
	}
	copy(header[:8], []byte("SHDVLT01"))
	binary.BigEndian.PutUint32(header[8:12], 1) // Deliberate legacy-format negative fixture.
	checksum := sha256.Sum256(header[:HeaderSize-32])
	copy(header[HeaderSize-32:], checksum[:])
	if _, err := f.WriteAt(header, 0); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if reopened, err := Open(path); err == nil {
		reopened.Close()
		t.Fatal("legacy container accepted without explicit migration")
	}
}
