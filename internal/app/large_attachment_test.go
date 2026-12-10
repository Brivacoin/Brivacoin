package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
)

// The opt-in test uses two separately keyed libp2p nodes on loopback, a real
// 50,000,000-byte source file and the same app service methods bound to Wails.
func TestPaidAttachment50MBOverTCP(t *testing.T) {
	if os.Getenv("BRIVACOIN_TEST_50MB") != "1" {
		t.Skip("set BRIVACOIN_TEST_50MB=1 to run the full-size payment and transfer")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	recipient := runningServiceForChain(t, "ibr-lab-paid-attachment-50mb")
	sender := followerService(t, recipient)
	discoverAppHosts(t, sender, []*Service{recipient})
	if err := sender.rpc.RequestWelcome(ctx, recipient.node.ID()); err != nil {
		t.Fatal(err)
	}
	const size = 50_000_000
	path := filepath.Join(t.TempDir(), "boundary.bin")
	input, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	wantHash := sha256.New()
	_, copyErr := io.CopyN(io.MultiWriter(input, wantHash), rand.Reader, size)
	closeErr := input.Close()
	if copyErr != nil || closeErr != nil {
		t.Fatalf("create input: write=%v, close=%v", copyErr, closeErr)
	}
	const message = "Complete encrypted attachment boundary"
	quote, err := sender.PrepareParcel(recipient.wallet.Address(), message, path, "")
	if err != nil {
		t.Fatal(err)
	}
	fee, err := policy.ParcelFee(uint64(quote.Size))
	if err != nil || fee == 0 || quote.Size < size || quote.Fee != ledger.FormatAmount(ledger.Amount(fee)) {
		t.Fatalf("invalid encrypted-size fee quote: size=%d fee=%s err=%v", quote.Size, quote.Fee, err)
	}
	before := sender.ledger.Balance(sender.wallet.Address())
	burned := recipient.ledger.Totals().Burned
	payment, err := sender.PayParcel(quote.Token)
	if err != nil || !safeParcelID(payment.TxID) {
		t.Fatalf("queue payment: id=%q err=%v", payment.TxID, err)
	}
	// Use a real eligible block time; no fake ledger, fixture credit or clock leap.
	cfg := recipient.cfg.Network.Ledger
	earliest := time.Unix(cfg.GenesisTime+cfg.SlotSeconds(), 0)
	if wait := time.Until(earliest); wait > 0 {
		select {
		case <-time.After(wait + 100*time.Millisecond):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if _, err := recipient.engine.Tick(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	tx, confirmed := recipient.ledger.ConfirmedTransaction(payment.TxID)
	if !confirmed || tx.Kind != ledger.PrivateDelivery || tx.Amount != ledger.Amount(fee) ||
		tx.DeliveryBytes != uint64(quote.Size) || tx.To != recipient.wallet.Address() {
		t.Fatal("recipient ledger did not confirm the quoted delivery charge")
	}
	if _, err := sender.RetryParcel(payment.TxID); err != nil {
		t.Fatal(err)
	}
	if _, err := sender.RetryParcel(payment.TxID); err != nil {
		t.Fatal(err)
	}
	out, err := sender.Outbox()
	if err != nil || len(out) != 1 || out[0].ID != payment.TxID || out[0].Status != "Delivered" {
		t.Fatalf("sender lacks durable delivery acknowledgement: %v", err)
	}
	in, err := recipient.ParcelInbox()
	if err != nil || len(in) != 1 || in[0].ID != payment.TxID || in[0].Sender != sender.wallet.Address() {
		t.Fatalf("wrong recipient inbox after retry: %v", err)
	}
	preview, err := recipient.ReadParcel(payment.TxID)
	if err != nil || preview.Size != size || preview.Name != "boundary.bin" || preview.Text != message {
		t.Fatalf("invalid recipient attachment metadata: %v", err)
	}
	outputPath := filepath.Join(t.TempDir(), "received.bin")
	if err := recipient.SaveParcelAttachment(payment.TxID, outputPath); err != nil {
		t.Fatal(err)
	}
	output, err := os.Open(outputPath)
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	gotHash := sha256.New()
	n, err := io.Copy(gotHash, output)
	want, got := fmt.Sprintf("%x", wantHash.Sum(nil)), fmt.Sprintf("%x", gotHash.Sum(nil))
	if err != nil || n != size || got != want {
		t.Fatalf("received bytes=%d want SHA256=%s got SHA256=%s error=%v", n, want, got, err)
	}
	if sender.ledger.Balance(sender.wallet.Address()) != before-ledger.Amount(fee) ||
		recipient.ledger.Totals().Burned != burned+ledger.Amount(fee) ||
		sender.ledger.Nonce(sender.wallet.Address()) != tx.Nonce {
		t.Fatal("retried delivery did not preserve a single confirmed charge")
	}
	status, err := sender.RecallParcel(payment.TxID)
	if err != nil || status != "Recalled" {
		t.Fatal("recall did not complete", status, err)
	}
	if items, err := recipient.ParcelInbox(); err != nil || len(items) != 0 {
		t.Fatal("recalled attachment still visible", err)
	}
	if items, err := sender.Outbox(); err != nil || len(items) != 0 {
		t.Fatal("recalled delivery remains in outbox", err)
	}
	if _, err = os.Stat(outputPath); err != nil {
		t.Fatal("recall touched a user-exported copy", err)
	}
	t.Logf("loopback TCP delivery: %d attachment bytes, %d envelope bytes, SHA256 %s, fee %s IBR, transaction %s", n, quote.Size, got, quote.Fee, payment.TxID)
}
