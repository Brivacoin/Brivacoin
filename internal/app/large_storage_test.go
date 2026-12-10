package app

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/filecrypto"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/storage"
)

// These are the published, decimal-byte fixture constants in test-3pc/fixtures.tsv.
const largeStorageBytes int64 = 3_000_000_000
const largeStorageDigest = "c42ac0f9515adcb32163195eee66c1674b6ec122412b91ec0e7a2355125cf335"

// writeLargeFixture generates exactly the same public synthetic content as the
// Windows/macOS fixture utilities. Its AES input and key are public test data.
func writeLargeFixture(t *testing.T, path string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	block, err := aes.NewCipher(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	generator := cipher.NewCBCEncrypter(block, make([]byte, aes.BlockSize))
	const batchSize = 1_000_000
	zeros, batch := make([]byte, batchSize), make([]byte, batchSize)
	hash := sha256.New()
	writer := io.MultiWriter(file, hash)
	for written := int64(0); written < largeStorageBytes; written += batchSize {
		generator.CryptBlocks(batch, zeros)
		if _, err := writer.Write(batch); err != nil {
			t.Fatal(err)
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if digest := hex.EncodeToString(hash.Sum(nil)); digest != largeStorageDigest {
		t.Fatalf("large fixture generation gave SHA-256 %s", digest)
	}
}

// TestPaidStorage3GBOverTCP uses real wallet signatures, a funded lease,
// encrypted staging, a separate physical vault, challenges and libp2p TCP
// streams over loopback. No application hooks or mocked RPC responses are used.
// The opt-in prevents routine builds from allocating about 9.1 GB of temp disk.
func TestPaidStorage3GBOverTCP(t *testing.T) {
	if os.Getenv("BRIVACOIN_TEST_3GB") != "1" {
		t.Skip("set BRIVACOIN_TEST_3GB=1 with 10 GB free temp space to run the 3 GB round trip")
	}
	uploader := runningServiceForChain(t, "ibr-lab-paid-storage-3gb")
	// Each remote slot holds one 4 MiB shard and its metadata. Leave a full
	// spare slot instead of duplicating the vault's private header/record layout.
	shards := (largeStorageBytes + filecrypto.PlainChunkSize - 1) / filecrypto.PlainChunkSize
	capacity := (shards + 1) * storage.MinCapacity
	host := followerServiceWithCapacity(t, uploader, capacity)
	discoverAppHosts(t, uploader, []*Service{host})
	if _, err := uploader.ClaimWelcomeBonus(); err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	source := filepath.Join(dir, "source-3gb.bin")
	writeLargeFixture(t, source)
	quote, err := uploader.QuotePath(source)
	if err != nil {
		t.Fatal(err)
	}
	if quote.Size != largeStorageBytes || quote.Price != ledger.FormatAmount(1_500_000) {
		t.Fatalf("unexpected quote %d bytes at %s IBR", quote.Size, quote.Price)
	}
	upload, err := uploader.Upload(quote.Token, 0)
	if err != nil {
		t.Fatal(err)
	}
	record, ok := uploader.files[upload.ID]
	if !ok || record.PendingUpload != nil || int64(len(record.Lease.Assignments)) != shards {
		t.Fatal("upload did not commit every shard to a signed remote lease")
	}
	for _, assignment := range record.Lease.Assignments {
		if assignment.PeerID != host.node.ID() || assignment.Address != host.wallet.Address() {
			t.Fatal("lease contains a holder other than the separate storage node")
		}
	}
	wantCipherBytes := largeStorageBytes + shards*16
	if stats := host.vault.Stats(); int64(stats.Shards) != shards || stats.Used != wantCipherBytes {
		t.Fatalf("remote vault holds %d shards, %d bytes; wanted %d and %d", stats.Shards, stats.Used, shards, wantCipherBytes)
	}
	if stats := uploader.vault.Stats(); stats.Shards != 0 {
		t.Fatalf("uploader unexpectedly stored %d shards locally", stats.Shards)
	}
	if _, err := os.Stat(uploader.uploadStage(record.Lease.ID)); !os.IsNotExist(err) {
		t.Fatalf("encrypted staging was not released: %v", err)
	}
	// Removing only this test-owned synthetic original and confirming absence
	// of staging ensures that recovery actually needs the remote vault.
	if err := os.Remove(source); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	clock := uploader.cfg.Network.Ledger
	eligible := time.Unix(clock.GenesisTime+int64(record.Lease.StartSlot+1)*clock.SlotSeconds(), 0)
	if delay := time.Until(eligible); delay > 0 {
		select {
		case <-time.After(delay + 100*time.Millisecond):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	round, err := uploader.engine.Tick(ctx, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if round.FailedAssignments != 0 || round.VerifiedBytes != uint64(wantCipherBytes) {
		t.Fatalf("proof round verified %d of %d bytes with %d failed assignments", round.VerifiedBytes, wantCipherBytes, round.FailedAssignments)
	}
	if _, err := host.rpc.Sync(ctx, uploader.node.ID()); err != nil {
		t.Fatal(err)
	}
	for _, node := range []*Service{uploader, host} {
		tx, found := node.ledger.ConfirmedTransaction(record.PaymentID)
		if !found || tx.Kind != ledger.StoragePayment || tx.Amount != 1_500_000 || tx.ContractID != record.Lease.ID || tx.Sender() != uploader.wallet.Address() || len(tx.Hosts) != 1 || tx.Hosts[0].Address != host.wallet.Address() {
			t.Fatal("node did not independently confirm the expected signed storage payment")
		}
	}
	dst := filepath.Join(dir, "download-3gb.bin")
	if err := uploader.DownloadTo(upload.ID, dst); err != nil {
		t.Fatal(err)
	}
	recovered, err := os.Open(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
	hash := sha256.New()
	gotBytes, err := io.Copy(hash, recovered)
	if err != nil {
		t.Fatal(err)
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if gotBytes != largeStorageBytes || digest != largeStorageDigest {
		t.Fatalf("recovered %d bytes with SHA-256 %s", gotBytes, digest)
	}
	// Delete through the same service used by the desktop button. A large
	// document can require several batches of acknowledgements from its host.
	deadline := time.Now().Add(2 * time.Minute)
	for {
		status, err := uploader.DeleteFile(upload.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(uploader.State().Files) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("3 GB deletion did not finish: %s", status)
		}
		time.Sleep(250 * time.Millisecond)
	}
	if stats := host.vault.Stats(); stats.Used != 0 || stats.Shards != 0 {
		t.Fatalf("deleted document still occupies the remote vault: %+v", stats)
	}
	if _, err := uploader.FileName(upload.ID); err == nil {
		t.Fatal("deleted document is still available to download")
	}
	t.Logf("verified paid TCP round trip and deletion of %d bytes across %d encrypted shards, SHA-256 %s", gotBytes, shards, digest)
}
