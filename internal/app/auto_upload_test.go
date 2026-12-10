package app

import (
	"brivacoin.local/ibr/pkg/ledger"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Actual TCP, encrypted shard, signed lease, payment and storage proof with
// exactly one remote host, no manually approved uploader. Both nodes use a
// small physical test container and a separate lab genesis.
func TestAutomaticOneHostStorageRoundTrip(t *testing.T) {
	uploader := runningServiceForChain(t, "ibr-lab-auto-upload-unit")
	host := followerService(t, uploader)
	discoverAppHosts(t, uploader, []*Service{host})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := uploader.rpc.RequestWelcome(ctx, uploader.node.ID()); err != nil {
		t.Fatal(err)
	}
	if _, err := uploader.node.Put(ctx, host.node.ID(), []byte("unauthorized test shard")); err == nil {
		t.Fatal("automatic host accepted a write without a funded lease")
	}
	input := bytes.Repeat([]byte("synthetic upload test\n"), 250)
	src := filepath.Join(t.TempDir(), "sample.txt")
	if err := os.WriteFile(src, input, 0600); err != nil {
		t.Fatal(err)
	}
	q, err := uploader.QuotePath(src)
	if err != nil {
		t.Fatal(err)
	}
	f, err := uploader.Upload(q.Token, 0)
	if err != nil {
		t.Fatal(err)
	}
	rec := uploader.files[f.ID]
	if rec.PendingUpload != nil || len(rec.Placements) != 1 || len(rec.Placements[0].Replicas) != 1 || rec.Placements[0].Replicas[0].PeerID != host.node.ID() {
		t.Fatal("wrong automatic single-host placement")
	}
	if host.vault.Stats().Used <= 0 {
		t.Fatal("host did not store ciphertext")
	}
	a := rec.Lease.Assignments[0]
	if len(a.Addresses) != 0 {
		t.Fatal("lease contains routing hints")
	}
	if err := uploader.engine.AuthorizeUpload(host.wallet.Address(), host.node.ID(), rec.Lease.ID, a.Hash, a.Size); err == nil {
		t.Fatal("wrong owner authorized")
	}
	if err := uploader.engine.AuthorizeUpload(uploader.wallet.Address(), host.node.ID(), rec.Lease.ID, a.Hash, a.Size+1); err == nil {
		t.Fatal("wrong shard size authorized")
	}
	// The scheduled proof boundary must be later than the signed lease start.
	now := time.Unix(uploader.cfg.Network.Ledger.GenesisTime+int64(rec.Lease.StartSlot+1)*uploader.cfg.Network.Ledger.SlotSeconds(), 0)
	// Tick's independent clock is real; wait at most a single ten-second lab slot.
	if wait := time.Until(now); wait > 0 {
		select {
		case <-time.After(wait + 100*time.Millisecond):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if _, err = uploader.engine.Tick(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, ok := uploader.ledger.ConfirmedTransaction(rec.PaymentID); !ok {
		t.Fatal("storage payment not confirmed")
	}
	if _, err = host.rpc.Sync(ctx, uploader.node.ID()); err != nil {
		t.Fatal(err)
	}
	if host.ledger.Balance(host.wallet.Address()) <= ledger.Amount(0) {
		t.Fatal("single host did not earn a reward")
	}
	dst := filepath.Join(t.TempDir(), "download.txt")
	if err = uploader.DownloadTo(f.ID, dst); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(got, input) {
		t.Fatal("recovered bytes differ", err)
	}
	if c, e := uploader.rpc.ResolveContact(ctx, host.wallet.Address()); e != nil || len(c.Addresses) != 0 {
		t.Fatal("address-only contact lookup failed", e)
	}
}
