package repair

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/p2p"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func randomPeer(t *testing.T) peer.ID {
	t.Helper()
	key, _, err := libcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestContinuousOutageAndRestart(t *testing.T) {
	id := randomPeer(t).String()
	start := time.Now().UTC().Truncate(time.Second)
	tracker := NewTracker(5 * time.Minute)
	for elapsed := time.Duration(0); elapsed < RepairDelay; elapsed += 4 * time.Minute {
		if err := tracker.Observe(id, false, start.Add(elapsed)); err != nil {
			t.Fatal(err)
		}
		if tracker.Eligible(id, start.Add(elapsed)) {
			t.Fatal("repair eligible before 48 hours")
		}
	}
	path := filepath.Join(t.TempDir(), "uptime.json")
	if err := tracker.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadTracker(path, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err = loaded.Observe(id, false, start.Add(RepairDelay)); err != nil {
		t.Fatal(err)
	}
	if !loaded.Eligible(id, start.Add(RepairDelay)) {
		t.Fatal("persisted continuous 48-hour outage not eligible")
	}
	if err = loaded.Observe(id, true, start.Add(RepairDelay+time.Minute)); err != nil {
		t.Fatal(err)
	}
	if loaded.Eligible(id, start.Add(RepairDelay+time.Minute)) {
		t.Fatal("successful probe did not reset outage")
	}
	_ = loaded.Observe(id, false, start.Add(RepairDelay+2*time.Minute))
	_ = loaded.Observe(id, false, start.Add(2*RepairDelay+2*time.Minute))
	if loaded.Eligible(id, start.Add(2*RepairDelay+2*time.Minute)) {
		t.Fatal("long observation gap incorrectly counted as downtime")
	}
}

type fakeTransport struct {
	online     map[string]bool
	candidates []peer.AddrInfo
	data       []byte
	writes     int
	deny       bool
}

func (f *fakeTransport) Remember([]p2p.Replica) error { return nil }
func (f *fakeTransport) Probe(_ context.Context, id string) error {
	if f.online[id] {
		return nil
	}
	return errors.New("offline")
}
func (f *fakeTransport) Discover(context.Context) ([]peer.AddrInfo, error) { return f.candidates, nil }
func (f *fakeTransport) Fetch(_ context.Context, _ string, replicas []p2p.Replica) ([]byte, error) {
	for _, r := range replicas {
		if f.online[r.PeerID] {
			return append([]byte(nil), f.data...), nil
		}
	}
	return nil, errors.New("unavailable")
}
func (f *fakeTransport) Put(_ context.Context, id string, _ []byte) (p2p.Replica, error) {
	if f.deny {
		return p2p.Replica{}, errors.New("write rejected")
	}
	f.writes++
	return p2p.Replica{PeerID: id}, nil
}

func TestRepairAfter48HoursOnlyAndFailedAckPreservesReference(t *testing.T) {
	old := randomPeer(t)
	live1 := randomPeer(t)
	live2 := randomPeer(t)
	replacement := randomPeer(t)
	data := []byte("opaque encrypted shard for repair")
	hash := sha256.Sum256(data)
	placements := []Placement{{Hash: hex.EncodeToString(hash[:]), Copies: 3, Replicas: []p2p.Replica{{PeerID: old.String()}, {PeerID: live1.String()}, {PeerID: live2.String()}}}}
	node := &fakeTransport{online: map[string]bool{live1.String(): true, live2.String(): true, replacement.String(): true}, candidates: []peer.AddrInfo{{ID: replacement}}, data: data}
	tracker := NewTracker(5 * time.Minute)
	manager := &Manager{Tracker: tracker}
	start := time.Now().UTC().Truncate(time.Second)
	got, report, err := manager.Check(context.Background(), node, placements, start)
	if err != nil {
		t.Fatal(err)
	}
	if report.Repaired != 0 || node.writes != 0 || got[0].Replicas[0].PeerID != old.String() {
		t.Fatal("temporary outage caused repair")
	}
	for elapsed := 4 * time.Minute; elapsed < RepairDelay; elapsed += 4 * time.Minute {
		if err = tracker.Observe(old.String(), false, start.Add(elapsed)); err != nil {
			t.Fatal(err)
		}
	}
	node.deny = true
	got, report, err = manager.Check(context.Background(), node, placements, start.Add(RepairDelay))
	if err != nil {
		t.Fatal(err)
	}
	if report.Repaired != 0 || len(report.Degraded) != 1 || got[0].Replicas[0].PeerID != old.String() {
		t.Fatal("failed acknowledgement discarded original reference")
	}
	node.deny = false
	got, report, err = manager.Check(context.Background(), node, placements, start.Add(RepairDelay+time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if report.Repaired != 1 || node.writes != 1 || got[0].Replicas[0].PeerID != replacement.String() {
		t.Fatal("continuous outage did not cause acknowledged replacement")
	}
	if placements[0].Replicas[0].PeerID != old.String() {
		t.Fatal("input placements mutated")
	}
}

func TestClockRollbackAndStaleObservation(t *testing.T) {
	id := randomPeer(t).String()
	now := time.Now().UTC()
	tracker := NewTracker(5 * time.Minute)
	_ = tracker.Observe(id, false, now)
	_ = tracker.Observe(id, false, now.Add(-time.Hour))
	if tracker.OfflineFor(id, now.Add(-time.Hour)) != 0 {
		t.Fatal("clock rollback was counted")
	}
	if tracker.Eligible(id, now.Add(72*time.Hour)) {
		t.Fatal("stale observation was counted")
	}
}
