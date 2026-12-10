package p2p

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"brivacoin.local/ibr/internal/meshcontact"
	"brivacoin.local/ibr/internal/peercontact"
)

// The bridge registry only resolves onion names of running nodes. All
// authentication, discovery, gossip and probe streams are real libp2p traffic.
func TestColdInstallUsesVolunteerAfterAllFoundersStop(t *testing.T) {
	gen := strings.Repeat("d", 64)
	br := &testWalletBridge{endpoints: map[string]string{}}
	type running struct {
		node *Node
		stop func()
	}
	await := func(reason string, check func() bool) {
		t.Helper()
		for end := time.Now().Add(12 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if check() {
				return
			}
		}
		t.Fatal(reason)
	}
	var seeds []meshcontact.Seed
	open := func(k byte, dir string) running {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		book, err := peercontact.Open(filepath.Join(dir, "wallet-contacts.json"), gen)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		n, err := New(ctx, Config{Network: "test-mesh", GenesisHash: gen, ParticipantOnion: true, RelayOnly: true, AllowPrivate: true, ContactBook: book, Identity: bytes.Repeat([]byte{k}, 32), OnionSeeds: seeds})
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		target, err := n.ParticipantTarget()
		if err != nil {
			cancel()
			n.Close()
			t.Fatal(err)
		}
		name := testServiceName(k)
		br.mu.Lock()
		br.endpoints[n.ID()+"@"+name] = target
		br.mu.Unlock()
		done := make(chan struct{})
		go func() { defer close(done); _ = n.RunWalletContacts(ctx, name, br) }()
		stopped := false
		stop := func() {
			if stopped {
				return
			}
			stopped = true
			cancel()
			<-done
			n.Close()
			br.mu.Lock()
			delete(br.endpoints, n.ID()+"@"+name)
			br.mu.Unlock()
		}
		t.Cleanup(stop)
		await("missing onion introduction", func() bool { return n.ownWalletContact() != nil })
		return running{n, stop}
	}
	var founders []running
	for i := byte(1); i <= 3; i++ {
		f := open(i, t.TempDir())
		founders = append(founders, f)
		seeds = append(seeds, meshcontact.Seed{PeerID: f.node.ID(), Hostname: testServiceName(i)})
	}
	volunteer := open(4, t.TempDir())
	await("no volunteer joined", func() bool { return volunteer.node.Peers() > 0 })
	for _, f := range founders {
		f.stop()
	}
	raw, err := volunteer.node.PublicPeerHints()
	if err != nil {
		t.Fatal(err)
	}
	hints, err := peercontact.DecodeHints(raw, gen, time.Now())
	if err != nil || len(hints) != 1 || hints[0].PeerID != volunteer.node.ID() {
		t.Fatal("export included others or omitted the local introduction", err)
	}
	fresh := t.TempDir()
	path := filepath.Join(fresh, peercontact.HintsFile)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	client := open(5, fresh)
	await("fresh install could not join through volunteer with every founder off", func() bool {
		_, known := client.node.WalletOnionContact(volunteer.node.ID())
		return known && client.node.HasWalletOnionConnection(volunteer.node.ID())
	})
	if err := client.node.Probe(t.Context(), volunteer.node.ID()); err != nil {
		t.Fatal(err)
	}
	client.stop()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	client = open(5, fresh)
	await("returning wallet lost volunteer after profile hint removed", func() bool { return client.node.HasWalletOnionConnection(volunteer.node.ID()) })
	if err := client.node.Probe(t.Context(), volunteer.node.ID()); err != nil {
		t.Fatal(err)
	}
}
