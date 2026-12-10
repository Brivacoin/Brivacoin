package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

// Two destinations for one shard. The first receipt must survive a failed
// parallel write, even though the whole shard is not yet complete.
func TestRetryOnlyMissingReplica(t *testing.T) {
	u := runningServiceForChain(t, "ibr-lab-resume-partial")
	good, broken := followerService(t, u), followerService(t, u)
	discoverAppHosts(t, u, []*Service{good, broken})
	if err := u.rpc.RequestWelcome(t.Context(), u.node.ID()); err != nil {
		t.Fatal(err)
	}
	var writes atomic.Int32
	var down atomic.Bool
	down.Store(true)
	for _, h := range []*Service{good, broken} {
		h.node.SetUploadAuthorizer(func(_ context.Context, peer, lease, hash string, size uint32) error {
			if peer != u.node.ID() {
				return os.ErrPermission
			}
			if h == good {
				writes.Add(1)
			} else if down.Load() {
				return errors.New("interrupted")
			}
			return u.engine.AuthorizeUpload(u.wallet.Address(), h.node.ID(), lease, hash, size)
		})
	}
	src := filepath.Join(t.TempDir(), "two-copies")
	if err := os.WriteFile(src, []byte("one of two lost"), 0600); err != nil {
		t.Fatal(err)
	}
	q, err := u.QuotePath(src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = u.Upload(q.Token, 0); err == nil {
		t.Fatal("partial success reported as final")
	}
	saved, err := loadCatalog(filepath.Join(u.dir, "catalog.enc"), u.wallet)
	if err != nil || len(saved) != 1 {
		t.Fatal("missing checkpoint", err)
	}
	for _, f := range saved {
		if len(f.ReceiptMasks) != 1 || f.ReceiptMasks[0] == 0 || f.UploadedShards != 0 || f.PendingUpload == nil {
			t.Fatal("partial receipt was lost")
		}
		original := f.PaymentID
		down.Store(false)
		u.advanceStorageQueue(t.Context(), "")
		after := u.files[f.ID]
		if writes.Load() != 1 || broken.vault.Stats().Shards != 1 || after.PendingUpload != nil || after.PaymentID != original || len(after.ReceiptMasks) != 0 {
			t.Fatal("retry replaced payment, lost or replayed receipt")
		}
	}
}

func TestHealthyHostFinishesWhenAnotherRefuses(t *testing.T) {
	u := runningServiceForChain(t, "ibr-lab-resume-isolated")
	good, broken := followerServiceWithCapacity(t, u, 48<<20), followerServiceWithCapacity(t, u, 48<<20)
	discoverAppHosts(t, u, []*Service{good, broken})
	if err := u.rpc.RequestWelcome(t.Context(), u.node.ID()); err != nil {
		t.Fatal(err)
	}
	broken.node.SetUploadAuthorizer(func(context.Context, string, string, string, uint32) error { return errors.New("host unavailable") })
	src := filepath.Join(t.TempDir(), "seven-shards")
	if err := os.WriteFile(src, make([]byte, 28_000_000), 0600); err != nil {
		t.Fatal(err)
	}
	q, err := u.QuotePath(src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = u.Upload(q.Token, 0); err == nil {
		t.Fatal("missing copies marked complete")
	}
	if good.vault.Stats().Shards != 7 || broken.vault.Stats().Shards != 0 {
		t.Fatalf("healthy host stalled %+v / %+v", good.vault.Stats(), broken.vault.Stats())
	}
	saved, err := loadCatalog(filepath.Join(u.dir, "catalog.enc"), u.wallet)
	if err != nil || len(saved) != 1 {
		t.Fatal("missing checkpoint", err)
	}
	for _, f := range saved {
		if f.PendingUpload == nil || len(f.ReceiptMasks) != 7 {
			t.Fatal("missing staged payment or mask")
		}
		for _, mask := range f.ReceiptMasks {
			if mask != 1 && mask != 2 {
				t.Fatal("wrong receipt count")
			}
		}
	}
}
