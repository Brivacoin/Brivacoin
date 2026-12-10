package app

import (
	"brivacoin.local/ibr/pkg/p2p"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Same wallet, signed lease, physical vault and file codec as the desktop.
// Both transports use local sockets in this integration test, without Tor.
func TestPuzzleAutoRoundTrip(t *testing.T) {
	u := runningServiceForChain(t, "ibr-lab-puzzle-auto")
	left, right := followerServiceWithCapacity(t, u, 32<<20), followerServiceWithCapacity(t, u, 32<<20)
	discoverAppHosts(t, u, []*Service{left, right})
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	if err := u.rpc.RequestWelcome(ctx, u.node.ID()); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Service{u, left, right} {
		s.publicTestnet = true
		if s.GetFileTransport() != "tor" {
			t.Fatal("must start Tor-only")
		}
		if err := s.SetFileTransport("auto"); err != nil {
			t.Fatal(err)
		}
	}
	dir := t.TempDir()
	data := bytes.Repeat([]byte("Brivacoin-2026"), 2000000)
	src, dst := filepath.Join(dir, "source"), filepath.Join(dir, "retrieved")
	if err := os.WriteFile(src, data, 0600); err != nil {
		t.Fatal(err)
	}
	q, err := u.QuotePath(src)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	uploaded, err := u.Upload(q.Token, 0)
	if err != nil {
		t.Fatal(err)
	}
	elapsed := time.Since(start)
	rec := u.files[uploaded.ID]
	if !rec.Puzzle || rec.DirectFiles || rec.FileMode != "auto" || rec.PendingUpload != nil || rec.QueuedUpload || fileHostCount(&rec) != 2 || rec.Lease.AutoRepair || len(rec.Lease.StandbyPeers) != 0 {
		t.Fatalf("incomplete puzzle, %d hosts, %s", fileHostCount(&rec), rec.Status)
	}
	for _, p := range rec.Placements {
		if len(p.Replicas) != 1 || left.vault.HasLease(p.Hash, rec.Lease.ID) == right.vault.HasLease(p.Hash, rec.Lease.ID) {
			t.Fatal("piece not placed exactly once")
		}
	}
	if !strings.Contains(u.State().Files[0].Status, "across 2 hosts") || !strings.Contains(u.State().Files[0].Status, "/s saved") {
		t.Fatal("missing host count")
	}
	recovered, err := loadCatalog(filepath.Join(u.dir, "catalog.enc"), u.wallet)
	if err != nil || recovered[uploaded.ID].FileMode != "auto" || !recovered[uploaded.ID].Puzzle {
		t.Fatalf("lost routing or split metadata on reload: %v", err)
	}
	start = time.Now()
	if err := u.DownloadTo(uploaded.ID, dst); err != nil {
		t.Fatal(err)
	}
	download := time.Since(start)
	got, err := os.ReadFile(dst)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("round trip changed data")
	}
	t.Logf("%d bytes, %d encrypted fragments on 2 local test hosts, upload %v, download %v, verified", len(data), len(rec.Placements), elapsed, download)
	// Verify that old catalogs can still retrieve encrypted fragments from their hosts.
	if err := os.RemoveAll(u.uploadStage(rec.Lease.ID)); err != nil {
		t.Fatal(err)
	}
	for _, old := range []string{"direct", "auto-direct", ""} {
		legacy := rec
		legacy.DirectFiles = old != "auto-direct"
		legacy.FileMode = old
		u.mu.Lock()
		u.files[rec.ID] = legacy
		raw, e := u.encodeCatalogLocked()
		u.mu.Unlock()
		if e != nil {
			t.Fatal(e)
		}
		files, e := decodeCatalog(raw, u.wallet)
		if e != nil {
			t.Fatal(e)
		}
		f := files[rec.ID]
		if f.Lease.ID != rec.Lease.ID || f.PaymentID != rec.PaymentID || sHasRetiredMode(u, &f) {
			t.Fatal("invalid restored route or receipt")
		}
	}
	if err := u.SetFileTransport("tor"); err != nil {
		t.Fatal(err)
	}
	if err := u.DownloadTo(uploaded.ID, dst+"-standard"); err != nil {
		t.Fatal(err)
	}
	if got, e := os.ReadFile(dst + "-standard"); e != nil || !bytes.Equal(got, data) {
		t.Fatal("old file differs after route upgrade")
	}
}

func sHasRetiredMode(u *Service, f *fileRecord) bool {
	return !validFileMode(u.activeUploadMode(f)) || u.fileRoutePaused(f)
}

func TestFileTransportPersistenceAndConsent(t *testing.T) {
	u := runningServiceForChain(t, "ibr-lab-puzzle-settings")
	if u.SetFileTransport("auto") == nil {
		t.Fatal("non-test participant changed route")
	}
	u.publicTestnet = true
	for _, old := range []string{"direct", "auto-direct", "unrecognized"} {
		if u.SetFileTransport(old) == nil {
			t.Fatal("accepted retired route", old)
		}
		path := filepath.Join(u.dir, fileRouteName)
		if err := os.WriteFile(path, []byte("v2:"+old+":"+u.cfg.Network.GenesisID), 0600); err != nil {
			t.Fatal(err)
		}
		u.loadFileTransport()
		want := "tor"
		if old == "auto-direct" {
			want = "auto"
		}
		f := fileRecord{FileMode: old, DirectFiles: old == "direct", QueuedUpload: true, Puzzle: true}
		if u.GetFileTransport() != want || u.activeUploadMode(&f) != want || u.fileRoutePaused(&f) {
			t.Fatal("incorrect upgrade", old)
		}
	}
	f := fileRecord{QueuedUpload: true, FileMode: "relay", Puzzle: true}
	if _, err := u.resumeQueuedUpload(t.Context(), &f); err == nil || err.Error() != relayPaused || f.PaymentNonce != 0 {
		t.Fatal("paused job acquired a nonce", err)
	}
}

// Extended run with eleven independent libp2p identities and storage vaults.
// Opt in explicitly to keep the ordinary desktop test suite lightweight.
func TestPuzzleTenLiveHolders(t *testing.T) {
	if os.Getenv("IBR_PUZZLE_TEN") != "1" {
		t.Skip("extended ten-holder test")
	}
	u := runningServiceForChain(t, "ibr-lab-puzzle-ten")
	var hosts []*Service
	for range 10 {
		hosts = append(hosts, followerService(t, u))
	}
	discoverAppHosts(t, u, hosts)
	for _, s := range append(hosts, u) {
		s.publicTestnet = true
		if err := s.SetFileTransport("auto"); err != nil {
			t.Fatal(err)
		}
	}
	if err := u.rpc.RequestWelcome(t.Context(), u.node.ID()); err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("1234567890"), 100000)
	src := filepath.Join(t.TempDir(), "sample")
	if err := os.WriteFile(src, data, 0600); err != nil {
		t.Fatal(err)
	}
	q, err := u.QuotePath(src)
	if err != nil {
		t.Fatal(err)
	}
	result, err := u.Upload(q.Token, 0)
	if err != nil {
		t.Fatal(err)
	}
	rec := u.files[result.ID]
	if fileHostCount(&rec) != 10 || len(rec.Placements) != 10 || rec.PendingUpload != nil {
		t.Fatalf("incomplete placement, %d hosts, %s", fileHostCount(&rec), rec.Status)
	}
	for _, h := range hosts {
		if h.vault.Stats().Shards != 1 {
			t.Fatal("expected one piece per holder")
		}
	}
	if err := u.DownloadTo(result.ID, src+".verified"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(src + ".verified")
	if err != nil || !bytes.Equal(data, got) {
		t.Fatal("ten-holder roundtrip differs")
	}
	t.Log("1 MB split into ten pieces, 10 distinct vaults, verified after reassembly")
}

func TestFileTransportRelayRoundTrip(t *testing.T) {
	u := runningServiceForChain(t, "ibr-lab-relay-test")
	a, b := followerService(t, u), followerService(t, u)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if err := a.node.Connect(ctx, b.node.Addresses()[0]); err != nil {
		t.Fatal(err)
	}
	discoverAppHosts(t, u, []*Service{a, b})
	if e := u.rpc.RequestWelcome(ctx, u.node.ID()); e != nil {
		t.Fatal(e)
	}
	for _, s := range []*Service{u, a, b} {
		s.publicTestnet = true
		if e := s.SetFileTransport("relay"); e != nil {
			t.Fatal(e)
		}
		if s.GetFileTransport() != "relay" {
			t.Fatal("relay mode missing")
		}
	}
	src := filepath.Join(t.TempDir(), "source")
	data := bytes.Repeat([]byte("private mesh"), 35000)
	if e := os.WriteFile(src, data, 0600); e != nil {
		t.Fatal(e)
	}
	q, e := u.QuotePath(src)
	if e != nil {
		t.Fatal(e)
	}
	res, e := u.Upload(q.Token, 0)
	if e != nil {
		t.Fatal(e)
	}
	f := u.files[res.ID]
	if f.uploadMode() != "relay" || f.PendingUpload != nil || f.QueuedUpload || fileHostCount(&f) != 2 {
		t.Fatal("relay upload incomplete", f.Status)
	}
	if e := os.RemoveAll(u.uploadStage(f.Lease.ID)); e != nil {
		t.Fatal(e)
	}
	if e := u.DownloadTo(res.ID, src+".result"); e != nil {
		t.Fatal(e)
	}
	got, e := os.ReadFile(src + ".result")
	if e != nil || !bytes.Equal(data, got) {
		t.Fatal("wrong bytes via relay")
	}
}
func TestFileTransportPreviousLANConsentIsNotPublic(t *testing.T) {
	u := runningServiceForChain(t, "ibr-lab-route-migration")
	u.publicTestnet = true
	if e := os.WriteFile(filepath.Join(u.dir, fileRouteName), []byte("direct:"+u.cfg.Network.GenesisID), 0600); e != nil {
		t.Fatal(e)
	}
	u.loadFileTransport()
	if u.GetFileTransport() != "tor" {
		t.Fatal("old consent upgraded silently")
	}
	for _, mode := range []string{"auto", "relay", "tor"} {
		if e := u.SetFileTransport(mode); e != nil {
			t.Fatal(e)
		}
		u.loadFileTransport()
		if u.GetFileTransport() != mode || p2p.FileRoute(u.withFileTransport(t.Context())) != mode {
			t.Fatal("lost route", mode)
		}
		if u.activeUploadMode(&fileRecord{FileMode: "tor"}) != "tor" {
			t.Fatal("private upload changed to direct")
		}
		if sHasRetiredMode(u, &fileRecord{FileMode: "auto-direct"}) {
			t.Fatal("revocation lost")
		}
	}
}
