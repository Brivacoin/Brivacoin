package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/chainnet"
	"brivacoin.local/ibr/pkg/filecrypto"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/repair"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/storage"
	"brivacoin.local/ibr/pkg/wallet"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func appWallet(t *testing.T) *wallet.Wallet {
	t.Helper()
	w, err := wallet.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// This exercises the real service, libp2p host and fixed-size vault with a small
// test allocation. The desktop's 10 GB minimum is not allocated by unit tests.
// Background timers are launched explicitly only in tests which need them.
func runningService(t *testing.T) *Service {
	t.Helper()
	return runningServiceForChain(t, "ibr-app-unit-test-v2")
}

func runningServiceForChain(t *testing.T, chain string) *Service {
	t.Helper()
	return runningServiceForChainAt(t, chain, time.Now())
}

func runningServiceForChainAt(t *testing.T, chain string, at time.Time) *Service {
	t.Helper()
	return runningServiceForEconomy(t, chain, at, 0)
}

func runningServiceForEconomy(t *testing.T, chain string, at time.Time, economy uint8) *Service {
	t.Helper()
	s, err := newService(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := appWallet(t)
	key, err := w.DeriveKey("p2p-identity", nil)
	if err != nil {
		t.Fatal(err)
	}
	private, err := libcrypto.UnmarshalEd25519PrivateKey(ed25519.NewKeyFromSeed(key[:]))
	clear(key[:])
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	clock := ledger.Config{ChainID: chain, EconomyVersion: economy}
	genesis := at.UTC().Truncate(time.Duration(clock.SlotSeconds()) * time.Second)
	cfg := localConfig{Version: 2, Allocation: 20 << 20, AllowPrivate: true, Listen: []string{"/ip4/" + net.IPv4(127, 0, 0, 1).String() + "/tcp/0"}, Network: NetworkConfig{Version: ledger.ProtocolVersion, AuthorityPeerID: id.String(), Ledger: ledger.Config{ChainID: chain, EconomyVersion: economy, GenesisTime: genesis.Unix(), ValidatorPublicKey: w.PublicKey()}}}
	cfg.Network.GenesisID = chainnet.GenesisID(cfg.Network.Ledger)
	v, err := storage.Create(filepath.Join(s.dir, "vault.dat"), cfg.Allocation)
	if err != nil {
		t.Fatal(err)
	}
	l, err := ledger.New(cfg.Network.Ledger)
	if err != nil {
		v.Close()
		t.Fatal(err)
	}
	s.fixedNetwork = &cfg.Network
	if err := s.start(w, cfg, v, l); err != nil {
		v.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func followerService(t *testing.T, authority *Service) *Service {
	t.Helper()
	return followerServiceWithCapacity(t, authority, authority.cfg.Allocation)
}

func followerServiceWithCapacity(t *testing.T, authority *Service, capacity int64) *Service {
	t.Helper()
	s, err := newService(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := authority.cfg
	cfg.Allocation = capacity
	cfg.Listen = []string{"/ip4/" + net.IPv4(127, 0, 0, 1).String() + "/tcp/0"}
	cfg.Network.Bootstrap = authority.node.Addresses()[:1]
	cfg.Uploaders = []string{authority.node.ID()}
	if cfg.Network.Ledger.IsLab() {
		cfg.Uploaders = nil
	}
	v, err := storage.Create(filepath.Join(s.dir, "vault.dat"), cfg.Allocation)
	if err != nil {
		t.Fatal(err)
	}
	l, err := ledger.New(cfg.Network.Ledger)
	if err != nil {
		v.Close()
		t.Fatal(err)
	}
	s.fixedNetwork = &cfg.Network
	if err := s.start(appWallet(t), cfg, v, l); err != nil {
		v.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func discoverAppHosts(t *testing.T, authority *Service, hosts []*Service) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		for _, s := range hosts {
			pctx, stop := context.WithTimeout(ctx, time.Second)
			_ = s.node.Publish(pctx)
			stop()
		}
		pctx, stop := context.WithTimeout(ctx, time.Second)
		found, err := authority.node.Discover(pctx)
		stop()
		if err == nil && len(found) == len(hosts) {
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(25 * time.Millisecond):
		}
	}
	t.Fatal("local bootstrap test hosts were not discovered")
}

func randomAppPeer(t *testing.T) string {
	t.Helper()
	key, _, err := libcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return id.String()
}

func addCatalogFixture(t *testing.T, s *Service) (fileRecord, []byte) {
	t.Helper()
	plain := bytes.Repeat([]byte("private content with an exact verified round trip\n"), 200)
	seed := s.wallet.Seed()
	defer clear(seed)
	replicas := []p2p.Replica{{PeerID: s.node.ID(), Addresses: s.node.Addresses()}, {PeerID: randomAppPeer(t)}, {PeerID: randomAppPeer(t)}}
	var placements []repair.Placement
	var assignments []rewards.Assignment
	m, err := filecrypto.Encrypt(seed, "private-notes.txt", bytes.NewReader(plain), func(hash string, data []byte) error {
		stored, err := s.vault.Put(data)
		if err != nil {
			return err
		}
		if stored != hash {
			t.Fatal("ciphertext hash mismatch")
		}
		placements = append(placements, repair.Placement{Hash: hash, Copies: 3, Replicas: replicas})
		for _, r := range replicas {
			assignments = append(assignments, rewards.Assignment{Hash: hash, Root: proof.MerkleRoot(data), Size: uint32(len(data)), PeerID: r.PeerID, Address: s.wallet.Address(), Addresses: r.Addresses})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := filecrypto.SealManifest(seed, m)
	if err != nil {
		t.Fatal(err)
	}
	id, err := randomID(32)
	if err != nil {
		t.Fatal(err)
	}
	l := rewards.Lease{ID: id, ChainID: s.cfg.Network.Ledger.ChainID, LogicalBytes: uint64(len(plain)), StartSlot: 0, EndSlot: rewards.MonthSlots, Assignments: assignments}
	if err := l.Sign(s.cfg.Network.Ledger, s.wallet); err != nil {
		t.Fatal(err)
	}
	price, err := rewards.MonthlyPrice(uint64(len(plain)))
	if err != nil {
		t.Fatal(err)
	}
	f := fileRecord{ID: m.ID, Name: m.Name, Size: m.Size, Price: ledger.FormatAmount(price), Created: time.Now().UTC().Format(time.RFC3339), Status: "Test ciphertext retained locally", Manifest: sealed, Placements: placements, Lease: l}
	s.mu.Lock()
	s.files[f.ID] = f
	err = s.saveCatalogLocked()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	return f, plain
}

func TestInitialStateWalletPreviewAndRestore(t *testing.T) {
	s, err := newService(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	initial := s.State()
	if initial.Screen != "setup" || initial.Running || initial.Balance != "0.00000000" || len(initial.Files) != 0 {
		t.Fatal("incorrect first-run state")
	}
	preview, err := s.GenerateWallet()
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.Fields(preview.Mnemonic)) != 12 || !wallet.ValidateAddress(preview.Address) {
		t.Fatal("invalid onboarding wallet")
	}
	other, err := newService(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	restored, err := other.RestoreWallet(preview.Mnemonic)
	if err != nil {
		t.Fatal(err)
	}
	if restored.Address != preview.Address {
		t.Fatal("onboarding recovery changed wallet")
	}
	stateJSON, err := json.Marshal(s.State())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stateJSON, []byte(preview.Mnemonic)) {
		t.Fatal("normal state response exposed recovery phrase")
	}
	if _, err := s.StartNode("a-long-enough-password", 4, "", ""); err == nil {
		t.Fatal("below-minimum desktop allocation accepted")
	}
	if _, err := os.Stat(filepath.Join(s.dir, "vault.dat")); !os.IsNotExist(err) {
		t.Fatal("invalid onboarding created a vault")
	}
}

func TestNetworkRejectsDifferentGenesisAndLegacyVersion(t *testing.T) {
	s := runningService(t)
	cfg := s.cfg.Network
	if err := validateNetwork(cfg); err != nil {
		t.Fatal(err)
	}
	if s.State().GenesisID != cfg.GenesisID {
		t.Fatal("desktop state omitted the genesis fingerprint")
	}
	cfg.Ledger.GenesisTime += ledger.SecondsPerSlot
	if err := validateNetwork(cfg); err == nil {
		t.Fatal("altered genesis time accepted")
	}
	cfg.GenesisID = chainnet.GenesisID(cfg.Ledger)
	cfg.Version = ledger.ProtocolVersion - 1
	if err := validateNetwork(cfg); err == nil {
		t.Fatal("import accepted an old network version")
	}
}

func TestManualWelcomeBonusUsesNetworkGrant(t *testing.T) {
	for _, c := range []struct {
		chain  string
		amount ledger.Amount
	}{
		{"ibr-app-ordinary-test", ledger.AtomsPerIBR},
		{"ibr-lab-bonus-test", 10 * ledger.AtomsPerIBR},
	} {
		t.Run(c.chain, func(t *testing.T) {
			s := runningServiceForChain(t, c.chain)
			if s.State().WelcomeClaimed {
				t.Fatal("new wallet already claimed its grant")
			}
			for range 2 {
				if _, err := s.ClaimWelcomeBonus(); err != nil {
					t.Fatal(err)
				}
			}
			if !s.State().WelcomeClaimed || s.ledger.Balance(s.wallet.Address()) != c.amount || s.ledger.Height() != 1 {
				t.Fatal("wallet did not receive exactly one network grant")
			}
		})
	}
}

func TestPayoutHistoryUsesRewardIndexAndValidatedCredits(t *testing.T) {
	s := runningService(t)
	for _, slot := range []uint64{0, 1, 5} {
		var weights []ledger.HostWeight
		if slot != 0 {
			weights = []ledger.HostWeight{{Address: s.wallet.Address(), Bytes: 4096}}
		}
		b, err := s.ledger.MakeBlock(slot, nil, weights)
		if err != nil {
			t.Fatal(err)
		}
		if err = b.Sign(s.wallet); err != nil {
			t.Fatal(err)
		}
		now := time.Unix(s.cfg.Network.Ledger.GenesisTime+int64(slot+1)*ledger.SecondsPerSlot, 0)
		if err = s.ledger.ApplyBlock(b, now); err != nil {
			t.Fatal(err)
		}
	}
	s.recordPayouts()
	if len(s.payouts) != 2 {
		t.Fatal("empty host hour was logged as a payout")
	}
	for i, payout := range s.payouts {
		credits, ok := s.ledger.PayoutsAt(uint64(i + 2))
		if !ok || payout.Amount != ledger.FormatAmount(credits[s.wallet.Address()]) {
			t.Fatal("displayed payout differs from replay-validated credits")
		}
	}
	s.recordPayouts()
	if len(s.payouts) != 2 {
		t.Fatal("confirmed payouts were logged twice")
	}
}

func TestRealServiceStatusAndExactPrivateQuote(t *testing.T) {
	s := runningService(t)
	state := s.State()
	if !state.Running || state.Screen != "dashboard" || state.Capacity != 20<<20 || state.Address != s.wallet.Address() || state.Balance != "0.00000000" {
		t.Fatal("live service state incorrect")
	}
	path := filepath.Join(t.TempDir(), "quote-source.bin")
	if err := os.WriteFile(path, make([]byte, 10000), 0600); err != nil {
		t.Fatal(err)
	}
	q, err := s.QuotePath(path)
	if err != nil {
		t.Fatal(err)
	}
	if q.Price != "0.00000005" || q.Size != 10000 || q.Balance != "0.00000000" || q.Token == "" {
		t.Fatal("quote used inexact monetary arithmetic")
	}
	b, _ := json.Marshal(q)
	if bytes.Contains(b, []byte(path)) || bytes.Contains(b, []byte(s.dir)) {
		t.Fatal("quote exposed local absolute paths")
	}
	if _, err := s.Upload(q.Token, 3); err == nil {
		t.Fatal("zero-balance client uploaded without confirmed payment funds")
	}
	if len(s.files) != 0 {
		t.Fatal("failed upload created a fake successful file")
	}
	if _, err := s.QuotePath(filepath.Dir(path)); err == nil {
		t.Fatal("directory accepted as upload")
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(t.TempDir(), "source-link")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		if _, err := s.QuotePath(link); err == nil {
			t.Fatal("symlink upload accepted")
		}
	}
	f, err := os.CreateTemp(t.TempDir(), "too-large-*")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxUploadBytes + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	if _, err := s.QuotePath(f.Name()); err == nil {
		t.Fatal("development upload size limit bypassed")
	}
}

func TestEncryptedCatalogBackupRecoveryAndTamper(t *testing.T) {
	s := runningService(t)
	record, _ := addCatalogFixture(t, s)
	backup, err := s.CatalogBackup()
	if err != nil {
		t.Fatal(err)
	}
	if json.Valid(backup) || bytes.Contains(backup, []byte(record.Name)) || bytes.Contains(backup, []byte(s.wallet.Mnemonic())) {
		t.Fatal("catalog backup exposes plaintext private metadata")
	}
	if _, err := decodeCatalog(backup, appWallet(t)); err == nil {
		t.Fatal("another wallet decrypted catalog")
	}
	path := filepath.Join(t.TempDir(), "catalog-backup.enc")
	if err := WriteExport(path, backup); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.files = map[string]fileRecord{}
	err = s.saveCatalogLocked()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ImportCatalog(path); err != nil {
		t.Fatal(err)
	}
	if got, ok := s.files[record.ID]; !ok || got.Name != record.Name || !bytes.Equal(got.Manifest, record.Manifest) {
		t.Fatal("catalog recovery lost authenticated file data")
	}
	backup[len(backup)-1] ^= 1
	tampered := filepath.Join(t.TempDir(), "tampered.enc")
	if err := WriteExport(tampered, backup); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportCatalog(tampered); err == nil {
		t.Fatal("tampered catalog imported")
	}
	if len(s.files) != 1 {
		t.Fatal("failed import mutated catalog")
	}
}

func TestCatalogRejectsOtherGenesisAndInvalidManifest(t *testing.T) {
	s := runningService(t)
	record, _ := addCatalogFixture(t, s)
	copyRecord := record
	foreign := s.cfg.Network.Ledger
	foreign.GenesisTime += ledger.SecondsPerSlot
	copyRecord.Lease.GenesisID = ""
	if err := copyRecord.Lease.Sign(foreign, s.wallet); err != nil {
		t.Fatal(err)
	}
	plain, err := json.Marshal(catalog{Version: 2, Files: map[string]fileRecord{record.ID: copyRecord}})
	if err != nil {
		t.Fatal(err)
	}
	seed := s.wallet.Seed()
	defer clear(seed)
	sealed, err := localfs.Seal(seed, plain, "catalog")
	clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "wrong-network.enc")
	if err := WriteExport(path, sealed); err != nil {
		t.Fatal(err)
	}
	if err := s.ImportCatalog(path); err == nil {
		t.Fatal("foreign-network recovery map accepted")
	}
	copyRecord = record
	copyRecord.Name = "different-name.txt"
	plain, err = json.Marshal(catalog{Version: 2, Files: map[string]fileRecord{record.ID: copyRecord}})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err = localfs.Seal(seed, plain, "catalog")
	clear(plain)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeCatalog(sealed, s.wallet); err == nil {
		t.Fatal("catalog name disagrees with authenticated manifest")
	}
}

func TestVerifiedDownloadAndExportsNeverOverwrite(t *testing.T) {
	s := runningService(t)
	record, plain := addCatalogFixture(t, s)
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing.txt")
	sentinel := []byte("do not replace this document")
	if err := os.WriteFile(existing, sentinel, 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.DownloadTo(record.ID, existing); err == nil {
		t.Fatal("download overwrote existing destination")
	}
	if err := WriteExport(existing, []byte("replacement")); err == nil {
		t.Fatal("export overwrote existing document")
	}
	got, err := os.ReadFile(existing)
	if err != nil || !bytes.Equal(got, sentinel) {
		t.Fatal("existing document was changed")
	}
	destination := filepath.Join(dir, "verified.txt")
	if err := s.DownloadTo(record.ID, destination); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(destination)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatal("download differs from original bytes", err)
	}
	if err := s.DownloadTo(record.ID, destination); err == nil {
		t.Fatal("second download overwrote first")
	}
	matches, err := filepath.Glob(filepath.Join(dir, ".shardvault-download-*"))
	if err != nil || len(matches) != 0 {
		t.Fatal("download left plaintext staging file behind")
	}
}

func TestUnlockRestoresEncryptedWalletCatalogAndFixedVault(t *testing.T) {
	s := runningService(t)
	record, _ := addCatalogFixture(t, s)
	address := s.wallet.Address()
	password := "test-only-wallet-password"
	if err := s.wallet.Save(filepath.Join(s.dir, "wallet.enc"), password); err != nil {
		t.Fatal(err)
	}
	if err := s.ledger.Save(filepath.Join(s.dir, "ledger.json")); err != nil {
		t.Fatal(err)
	}
	if err := s.saveConfig(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if s.State().Screen != "unlock" {
		t.Fatal("existing encrypted wallet did not show unlock screen")
	}
	if _, err := s.Unlock("incorrect-long-password"); err == nil {
		t.Fatal("wrong password unlocked service")
	}
	state, err := s.Unlock(password)
	if err != nil {
		t.Fatal(err)
	}
	if !state.Running || state.Address != address || state.Capacity != 20<<20 {
		t.Fatal("unlock changed identity or allocation")
	}
	if _, ok := s.files[record.ID]; !ok {
		t.Fatal("unlock lost encrypted catalog")
	}
	// Close must cancel any in-flight background work instead of waiting for a
	// fixed timer or deadlocking on the service operation lock.
	done := make(chan error, 1)
	go func() { done <- s.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("service shutdown did not finish promptly")
	}
}

func TestLedgerOverviewAtGenesis(t *testing.T) {
	s := runningService(t)
	state := s.State()
	o := state.Overview
	if o == nil {
		t.Fatal("missing ledger overview")
	}
	if o.Height != "0" || o.Minted != "0.00000000" || o.Burned != "0.00000000" || o.Circulating != "0.00000000" || o.WelcomeRemaining != "100000.00000000" || o.RemainingLifetimeCap != "75000000.00000000" {
		t.Fatalf("unexpected genesis overview: %+v", o)
	}
}

// The desktop needs connection status without transport routes or a peer count.
func TestDesktopStateOmitsNetworkAddresses(t *testing.T) {
	route := "/ip4/127.0.0.1/tcp/47000"
	raw, err := json.Marshal(State{Addresses: []string{route}, Status: "Online"})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if _, exists := fields["addresses"]; exists || bytes.Contains(raw, []byte(route)) {
		t.Fatal("desktop state exposed transport routes")
	}
	if _, exposed := fields["peerCount"]; exposed || string(fields["status"]) != `"Online"` {
		t.Fatal("desktop state must expose only connectivity status for connected peers")
	}
}
