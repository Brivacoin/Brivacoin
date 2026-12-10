package app

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/internal/localfs"
)

func TestLocalUsageHistory(t *testing.T) {
	base := time.Unix(1806001200, 0).Truncate(time.Hour)
	u := NodeUsage{Since: base.Unix()}
	u.record(base, 4500*time.Millisecond, 0, 4)
	u.record(base.Add(5*time.Second), 5500*time.Millisecond, 5, 0)
	u.record(base.Add(time.Hour), time.Hour, 8, 9)
	if u.RunningSeconds != 10 || u.Received != 13 || u.Sent != 13 || len(u.Hours) != 2 {
		t.Fatalf("incorrect sampled traffic or uptime: %+v", u)
	}
	path := filepath.Join(t.TempDir(), "node-usage.json")
	data, _ := json.Marshal(u)
	if err := localfs.AtomicWrite(path, data); err != nil {
		t.Fatal(err)
	}
	loaded, err := readUsage(path, base.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	loaded.record(base.Add(30*24*time.Hour), time.Second, 0, 0)
	if loaded.Since != base.Unix() || loaded.Received != 13 || loaded.Sent != 13 || loaded.RunningSeconds != 11 || len(loaded.Hours) != 1 || loaded.Hours[0].Received != 8 {
		t.Fatalf("pruning erased totals or retained expired hour: %+v", loaded)
	}
}
