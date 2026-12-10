package app

import (
	"brivacoin.local/ibr/pkg/policy"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Exercise the normal (non-QUIC) transport on an isolated loopback test
// network. Each holder runs a real libp2p host and a separate disk vault.
func TestPuzzlePaidSmallFile(t *testing.T) {
	for _, n := range []int{1, 2, 3, 5, 10} {
		t.Run(fmt.Sprintf("%d-hosts", n), func(t *testing.T) {
			t.Parallel()
			u := runningServiceForChain(t, fmt.Sprintf("ibr-lab-puzzle-hosts-%d", n))
			u.publicTestnet = true
			hosts := make([]*Service, n)
			for i := range hosts {
				hosts[i] = followerServiceWithCapacity(t, u, 10<<20)
			}
			discoverAppHosts(t, u, hosts)
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			if err := u.rpc.RequestWelcome(ctx, u.node.ID()); err != nil {
				t.Fatal(err)
			}
			original := bytes.Repeat([]byte("Synthetic public document.\n"), 1234)
			dir := t.TempDir()
			src := filepath.Join(dir, "sample.txt")
			if err := os.WriteFile(src, original, 0600); err != nil {
				t.Fatal(err)
			}
			quote, err := u.QuotePath(src)
			if err != nil {
				t.Fatal(err)
			}
			uploaded, err := u.Upload(quote.Token, 0)
			if err != nil {
				t.Fatal(err)
			}
			f := u.files[uploaded.ID]
			if !f.Puzzle || f.DirectFiles || len(f.Placements) != n || fileHostCount(&f) != n || len(f.Lease.Assignments) != n || f.Lease.AutoRepair || len(f.Lease.StandbyPeers) != 0 {
				t.Fatalf("wanted one record per holder, got %d assignments on %d hosts", len(f.Lease.Assignments), fileHostCount(&f))
			}
			k := n
			if n >= 3 {
				k = policy.RecoveryData(n)
				if int(f.Lease.RecoveryHosts) != n || f.KeepEncrypted {
					t.Fatal("missing erasure layout")
				}
			} else if !f.KeepEncrypted {
				t.Fatal("missing protected local staging")
			}
			if _, e := loadCatalog(filepath.Join(u.dir, "catalog.enc"), u.wallet); e != nil {
				t.Fatal("cannot reload catalog", e)
			}
			var stored int64
			for _, h := range hosts {
				stats := h.vault.Stats()
				if stats.Shards != 1 || stats.Used < int64(len(original)/k+16) || stats.Used > int64((len(original)+k-1)/k+16) {
					t.Fatalf("host has unexpected share: %+v", stats)
				}
				stored += stats.Used
			}
			expected := int64(len(original) + 16*n + (n-k)*((len(original)+k-1)/k))
			if stored != expected || u.vault.Stats().Shards != 0 {
				t.Fatal("duplicate or local storage")
			}
			if err := os.Remove(src); err != nil {
				t.Fatal(err)
			}
			cfg := u.cfg.Network.Ledger
			eligible := time.Unix(cfg.GenesisTime+int64(f.Lease.StartSlot+1)*cfg.SlotSeconds(), 0)
			if wait := time.Until(eligible); wait > 0 {
				select {
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(wait + 100*time.Millisecond):
				}
			}
			proofs, err := u.engine.Tick(ctx, time.Now())
			if err != nil || proofs.FailedAssignments != 0 || proofs.VerifiedBytes != uint64(stored) {
				t.Fatalf("expected %d verified bytes, got %d with %d failures: %v", stored, proofs.VerifiedBytes, proofs.FailedAssignments, err)
			}
			payment, ok := u.ledger.ConfirmedTransaction(f.PaymentID)
			if !ok || payment.ContractID != f.Lease.ID || len(payment.Hosts) != n {
				t.Fatal("incorrect payment")
			}
			// Remove real storage holders after the paid proof. For 1–2 hosts
			// this exercises the retained encrypted backup. Other layouts require
			// remote recovery from a threshold subset.
			lost := max(1, n-k)
			for _, h := range hosts[:lost] {
				if err := h.Close(); err != nil {
					t.Fatal(err)
				}
			}
			dst := filepath.Join(dir, "downloaded.txt")
			if err := u.DownloadTo(uploaded.ID, dst); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(dst)
			if err != nil || !bytes.Equal(got, original) {
				t.Fatal("recovery differs", err)
			}
		})
	}
}
