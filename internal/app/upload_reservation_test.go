package app

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
)

// Exercise the real encrypted wallet and catalog. Simulate shutdown after one
// of two authorized receipts. No credentials or fixtures leave TempDir.
func TestUploadReservationCatalogAndPaymentPriority(t *testing.T) {
	for _, kind := range []string{"transfer", "message"} {
		t.Run(kind, func(t *testing.T) {
			check := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			owner := runningServiceForChainAt(t, "ibr-lab-reserve-"+kind, time.Now().Add(-time.Minute))
			host := followerService(t, owner)
			discoverAppHosts(t, owner, []*Service{host})
			check(owner.rpc.RequestWelcome(t.Context(), owner.node.ID()))
			to := host.wallet.Address()
			prior, _, err := owner.approveTransfer(to, 1)
			check(err)
			src := filepath.Join(t.TempDir(), "test.bin")
			check(os.WriteFile(src, bytes.Repeat([]byte{19}, 5_000_000), 0600))
			q, err := owner.QuotePath(src)
			check(err)
			summary, err := owner.Upload(q.Token, 0)
			check(err)
			f := owner.files[summary.ID]
			if !f.QueuedUpload || len(f.Placements) != 2 {
				t.Fatalf("expected 2 unsigned pieces, got %d", len(f.Placements))
			}
			check(owner.CancelQueuedTransfer(prior))
			f.ReservedUpload = true
			f.ReceiptMasks = []byte{1, 0}
			f.UploadedShards = 1
			f.GrantAt = time.Now().UnixMilli()
			check(owner.storeRecord(f))
			recovered, err := loadCatalog(filepath.Join(owner.dir, "catalog.enc"), owner.wallet)
			check(err)
			saved := recovered[f.ID]
			if !saved.ReservedUpload || !saved.QueuedUpload || saved.PaymentNonce != 0 || saved.PaymentID != "" || !bytes.Equal(saved.ReceiptMasks, f.ReceiptMasks) || owner.storagePaymentPending() {
				t.Fatal("staging reserved a nonce or lost an acknowledged piece")
			}
			if ok, err := owner.fundStagedUpload(t.Context(), &saved, time.Now()); err == nil || ok {
				t.Fatal("allocated fee before complete receipts")
			}
			if err := owner.reserveApproval(owner.ledger.Balance(owner.wallet.Address())); err == nil {
				t.Fatal("reserved fee spendable twice")
			}
			if kind == "transfer" {
				id, wait, err := owner.approveTransfer(to, 100)
				check(err)
				if wait {
					t.Fatal("payment waited on the unsigned upload")
				}
				tx, err := owner.nextWalletTransaction(id)
				check(err)
				if tx == nil || tx.Nonce != 1 || tx.Kind != ledger.Transfer {
					t.Fatal("user transfer not signed first")
				}
			} else {
				q, err := owner.PrepareParcel(to, "priority test", "", "")
				check(err)
				_, tx, err := owner.approveParcel(t.Context(), q.Token)
				check(err)
				if tx == nil || tx.Nonce != 1 || tx.Kind != ledger.PrivateDelivery {
					t.Fatal("message not signed first")
				}
			}
			saved.ReceiptMasks = []byte{1, 1}
			saved.UploadedShards = 2
			if ok, err := owner.fundStagedUpload(t.Context(), &saved, time.Now()); err != nil || ok || saved.PaymentNonce != 0 {
				t.Fatal("storage fee overtook the priority transaction", err)
			}
			saved.PaymentNonce = 1
			check(owner.storeRecord(saved))
			if _, err := loadCatalog(filepath.Join(owner.dir, "catalog.enc"), owner.wallet); err == nil {
				t.Fatal("accepted ambiguous storage journal")
			}
		})
	}
}
