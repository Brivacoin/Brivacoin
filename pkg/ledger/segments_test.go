package ledger

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/policy"
)

func archiveFixture(t *testing.T) fixture {
	t.Helper()
	f := newFixture(t)
	f.cfg.ChainID = policy.PublicBetaPrefix + "segment-tests"
	f.cfg.EconomyVersion = policy.HourlyDualVersion
	var err error
	f.ledger, err = New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func readHeader(t *testing.T, path string) diskLedger {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var d diskLedger
	if err = json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestHourlySegmentsReplayAndExport(t *testing.T) {
	f := archiveFixture(t)
	file := filepath.Join(t.TempDir(), "ledger.json")
	now := time.Unix(10000, 0)
	hosts := []HostWeight{{f.host.Address(), 900}}
	for i := 0; i < 3*segmentBlocks+2; i++ {
		b := f.block(t, uint64(i), nil, hosts)
		if i < segmentBlocks-2 {
			if err := f.ledger.ApplyBlock(b, now); err != nil {
				t.Fatal(err)
			}
		} else if err := f.ledger.ApplyBlockAndSave(b, now, file); err != nil {
			t.Fatal(err)
		}
		if i == segmentBlocks || i == 2*segmentBlocks-1 {
			copy, err := LoadAt(file, f.cfg, now)
			if err != nil || !reflect.DeepEqual(f.ledger.Snapshot(), copy.Snapshot()) {
				t.Fatal("boundary replay", err)
			}
			f.ledger = copy
		}
	}
	d := readHeader(t, file)
	if d.Archive == nil || d.Archive.Prefix.Height != 3*segmentBlocks || len(d.Blocks) != 2 {
		t.Fatal("unexpected tail")
	}
	if err := f.ledger.Save(file); err != nil {
		t.Fatal(err)
	}
	list, err := os.ReadDir(file + ".segments")
	if err != nil || len(list) != 3 {
		t.Fatal("non-idempotent archive", len(list), err)
	}
	export := filepath.Join(t.TempDir(), "copy.json")
	if err = f.ledger.Save(export); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(file+".segments", list[0].Name())); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadAt(file, f.cfg, now); err == nil {
		t.Fatal("missing segment accepted")
	}
	copy, err := LoadAt(export, f.cfg, now)
	if err != nil || !reflect.DeepEqual(f.ledger.Snapshot(), copy.Snapshot()) {
		t.Fatal("independent export lost state", err)
	}
	for _, height := range []uint64{1, segmentBlocks, 360, d.Archive.Height} {
		a, ok := f.ledger.PayoutsAt(height)
		b, found := copy.PayoutsAt(height)
		if !ok || !found || !reflect.DeepEqual(a, b) {
			t.Fatal("payout replay mismatch", height)
		}
	}
	name, err := segmentPath(export, d.Archive.Prefix)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(name, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadAt(export, f.cfg, now); err == nil {
		t.Fatal("damaged segment accepted")
	}
	if err = copy.Save(export); err == nil {
		t.Fatal("overwrote an immutable segment")
	}
}

func TestHourlySegmentFailedCommitAndRetry(t *testing.T) {
	f := archiveFixture(t)
	file := filepath.Join(t.TempDir(), "ledger.json")
	now := time.Unix(10000, 0)
	for i := 0; i < segmentBlocks-1; i++ {
		if err := f.ledger.ApplyBlock(f.block(t, uint64(i), nil, nil), now); err != nil {
			t.Fatal(err)
		}
	}
	last := f.block(t, segmentBlocks-1, nil, nil)
	if err := f.ledger.Save(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file+".segments", []byte("busy"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.ApplyBlockAndSave(last, now, file); err == nil {
		t.Fatal("invalid directory ignored")
	}
	before, err := LoadAt(file, f.cfg, now)
	if err != nil || before.Height() != segmentBlocks-1 || f.ledger.Height() != before.Height() {
		t.Fatal("failed write advanced ledger", err)
	}
	if err = os.Remove(file + ".segments"); err != nil {
		t.Fatal(err)
	}
	// Simulate interruption after the durable archive write but before the
	// atomic manifest replacement. The previous head is still authoritative.
	if _, err = publishSegment(file, segmentRef{}, append(f.ledger.BlocksSince(0), last)); err != nil {
		t.Fatal(err)
	}
	before, err = LoadAt(file, f.cfg, now)
	if err != nil || before.Height() != segmentBlocks-1 {
		t.Fatal("orphan segment was replayed", err)
	}
	if err = before.ApplyBlockAndSave(last, now, file); err != nil {
		t.Fatal(err)
	}
	after, err := LoadAt(file, f.cfg, now)
	if err != nil || after.Height() != segmentBlocks {
		t.Fatal("retry failed", err)
	}
	d := readHeader(t, file)
	d.Archive.Tip = "wrong"
	if err = writeSnapshot(file, d); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadAt(file, f.cfg, now); err == nil {
		t.Fatal("wrong terminal tip accepted")
	}
}

func TestLegacySnapshotUnsegmented(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(t.TempDir(), "legacy.json")
	now := time.Unix(1000000, 0)
	for i := 0; i < segmentBlocks; i++ {
		if err := f.ledger.ApplyBlock(f.block(t, uint64(i), nil, nil), now); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.ledger.Save(path); err != nil {
		t.Fatal(err)
	}
	d := readHeader(t, path)
	if d.Archive != nil || len(d.Blocks) != segmentBlocks {
		t.Fatal("legacy format changed")
	}
	if _, err := os.Lstat(path + ".segments"); !os.IsNotExist(err) {
		t.Fatal("unexpected archive for legacy network")
	}
}
