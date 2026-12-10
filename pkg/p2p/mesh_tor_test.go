package p2p

import (
	"context"
	"crypto/rand"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"brivacoin.local/ibr/internal/meshcontact"
	"brivacoin.local/ibr/internal/onion"
	"brivacoin.local/ibr/internal/peercontact"
	"crypto/ed25519"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

// Set IBR_TEST_PRIVATE_TOR=1 only when PATH's Tor binary is configured for an
// isolated test network. Every node runs a separate real Tor process.
func TestRealTorMeshColdJoinAfterFirstStops(t *testing.T) {
	if os.Getenv("IBR_TEST_PRIVATE_TOR") != "1" {
		t.Skip("requires private Tor directory authorities")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	gen := strings.Repeat("a", 64)
	var seeds []meshcontact.Seed
	var networkKeys, onionKeys [5][32]byte
	for i := range networkKeys {
		rand.Read(networkKeys[i][:])
		rand.Read(onionKeys[i][:])
		key, err := libcrypto.UnmarshalEd25519PrivateKey(ed25519.NewKeyFromSeed(networkKeys[i][:]))
		if err != nil {
			t.Fatal(err)
		}
		id, err := peer.IDFromPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		if i < 3 {
			seeds = append(seeds, meshcontact.Seed{PeerID: id.String(), Hostname: onion.ParticipantHostname(onionKeys[i])})
		}
	}
	open := func(i int) (*Node, func()) {
		dir := t.TempDir()
		if err := onion.InstallParticipantIdentity(dir, onionKeys[i]); err != nil {
			t.Fatal(err)
		}
		book, err := peercontact.Open("", gen)
		if err != nil {
			t.Fatal(err)
		}
		local, stop := context.WithCancel(ctx)
		n, err := New(local, Config{Network: "tor-mesh-test", GenesisHash: gen, ParticipantOnion: true, RelayOnly: true, AllowPrivate: true, ContactBook: book, OnionSeeds: seeds, Identity: networkKeys[i][:]})
		if err != nil {
			t.Fatal(err)
		}
		target, err := n.ParticipantTarget()
		if err != nil {
			t.Fatal(err)
		}
		p, err := onion.StartParticipant(local, dir, target)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { defer close(done); _ = n.RunWalletContacts(local, p.Hostname, p) }()
		closeNode := sync.OnceFunc(func() { stop(); p.Close(); <-done; n.Close() })
		t.Cleanup(closeNode)
		return n, closeNode
	}
	await := func(a, b *Node) {
		for ctx.Err() == nil {
			if a.HasWalletOnionConnection(b.ID()) {
				probe, cancel := context.WithTimeout(ctx, 3*time.Second)
				err := a.Probe(probe, b.ID())
				cancel()
				if err == nil {
					return
				}
			}
			time.Sleep(150 * time.Millisecond)
		}
		t.Fatal("timed out waiting for authenticated Tor application stream")
	}
	a, closeA := open(0)
	b, _ := open(1)
	c, _ := open(2)
	d, _ := open(3)
	await(a, b)
	await(b, c)
	await(d, b)
	t.Log("first four independent nodes reachable through private Tor")
	closeA()
	e, _ := open(4)
	await(e, b)
	await(e, c)
	await(d, e)
	t.Log("new wallet with empty cache reached two surviving seed participants; fourth wallet reached new wallet")
}
