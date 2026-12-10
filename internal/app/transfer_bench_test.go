package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Same workload on both builds. The synthetic delay is per authorization,
// not a simulation of a specific ISP or an external Tor route.
func TestEncrypted28MB(t *testing.T) {
	if os.Getenv("IBR_BENCH_28MB") != "1" {
		t.Skip("opt-in three-node bulk test")
	}
	u := runningServiceForChain(t, "ibr-lab-measure-bulk")
	hosts := []*Service{followerServiceWithCapacity(t, u, 48<<20), followerServiceWithCapacity(t, u, 48<<20)}
	discoverAppHosts(t, u, hosts)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := u.rpc.RequestWelcome(ctx, u.node.ID()); err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		h.node.SetUploadAuthorizer(func(ctx context.Context, peerID, leaseID, hash string, size uint32) error {
			if peerID != u.node.ID() {
				return os.ErrPermission
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(120 * time.Millisecond):
			}
			return u.engine.AuthorizeUpload(u.wallet.Address(), h.node.ID(), leaseID, hash, size)
		})
	}
	d := t.TempDir()
	data := bytes.Repeat([]byte("Brivacoin-2026"), 2000000)
	if len(data) != 28000000 {
		t.Fatal(len(data))
	}
	src, dst := filepath.Join(d, "source"), filepath.Join(d, "output")
	if err := os.WriteFile(src, data, 0600); err != nil {
		t.Fatal(err)
	}
	q, err := u.QuotePath(src)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	result, err := u.Upload(q.Token, 0)
	if err != nil {
		t.Fatal(err)
	}
	up := time.Since(start)
	for _, h := range hosts {
		if h.vault.Stats().Shards != 7 {
			t.Fatalf("incomplete host %+v", h.vault.Stats())
		}
	}
	downStart := time.Now()
	if err = u.DownloadTo(result.ID, dst); err != nil {
		t.Fatal(err)
	}
	down := time.Since(downStart)
	got, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("round trip differs", err)
	}
	t.Logf("28 MB, 2 copies, 14 writes, upload %.3fs, download %.3fs, verified", up.Seconds(), down.Seconds())
}
