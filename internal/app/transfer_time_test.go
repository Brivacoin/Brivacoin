package app

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/storage"
)

func TestBulkDeadlineUsesWANReplicaBytesAndStaysBounded(t *testing.T) {
	s := &Service{}
	if got := s.storageTransferTimeout(6_000_000_000); got != 30*time.Minute {
		t.Fatalf("local network deadline changed to %v", got)
	}
	s.cfg.Network.Transport = "internet"
	for _, tc := range []struct {
		size int64
		want time.Duration
	}{
		{0, 30 * time.Minute},
		{1, 30*time.Minute + time.Second},
		{3_000_000_000, 30*time.Minute + 23438*time.Second},
		{6_000_000_000, 30*time.Minute + 46875*time.Second},
		{math.MaxInt64, 24 * time.Hour},
	} {
		if got := s.storageTransferTimeout(tc.size); got != tc.want {
			t.Fatalf("wire bytes %d: got %v want %v", tc.size, got, tc.want)
		}
	}
	l := rewards.Lease{Assignments: []rewards.Assignment{{Size: 4096}, {Size: 4096}, {Size: 316}}}
	if got := uploadWireBytes(l); got != 8508 {
		t.Fatalf("wire byte count omitted a replica: %d", got)
	}
}

func TestStagedRetrySkipsReceiptedShardAndKeepsOriginalPayment(t *testing.T) {
	uploader := runningServiceForChain(t, "ibr-lab-upload-resume-test")
	host := followerService(t, uploader)
	discoverAppHosts(t, uploader, []*Service{host})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := uploader.rpc.RequestWelcome(ctx, uploader.node.ID()); err != nil {
		t.Fatal(err)
	}

	// Inject an interruption after the first confirmed ciphertext write. All
	// successful authorizations still check the normal funded lease.
	var mu sync.Mutex
	firstHash := ""
	interrupt := true
	host.node.SetUploadAuthorizer(func(ctx context.Context, peerID, leaseID, hash string, size uint32) error {
		mu.Lock()
		defer mu.Unlock()
		if peerID != uploader.node.ID() {
			return errors.New("unexpected test uploader")
		}
		if err := uploader.engine.AuthorizeUpload(uploader.wallet.Address(), host.node.ID(), leaseID, hash, size); err != nil {
			return err
		}
		if firstHash == "" {
			firstHash = hash
			return nil
		}
		if interrupt || hash == firstHash {
			return errors.New("test interruption or repeated first shard")
		}
		return nil
	})
	path := filepath.Join(t.TempDir(), "two-shards.bin")
	if err := os.WriteFile(path, make([]byte, storage.ShardSize+100), 0600); err != nil {
		t.Fatal(err)
	}
	q, err := uploader.QuotePath(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = uploader.Upload(q.Token, 0); err == nil {
		t.Fatal("the first attempt should stop after a single receipt")
	}
	saved, err := loadCatalog(filepath.Join(uploader.dir, "catalog.enc"), uploader.wallet)
	if err != nil || len(saved) != 1 {
		t.Fatalf("expected one durable staged catalog entry, got %d, %v", len(saved), err)
	}
	var file fileRecord
	for _, item := range saved {
		file = item
	}
	if file.UploadedShards != 1 || file.PendingUpload == nil {
		t.Fatal("first receipt or pending transaction was lost")
	}
	paymentID := file.PendingUpload.ID()
	mu.Lock()
	interrupt = false
	mu.Unlock()
	if err = uploader.resumeAutomaticUpload(ctx, &file); err != nil {
		t.Fatal(err)
	}
	if file.PaymentID != paymentID || file.PendingUpload != nil || file.UploadedShards != 0 || host.vault.Stats().Shards != 2 {
		t.Fatal("retry did not finish the two original paid placements")
	}
	if _, err = os.Stat(uploader.uploadStage(file.Lease.ID)); !os.IsNotExist(err) {
		t.Fatalf("finished upload still has staging: %v", err)
	}
}
