package p2p

import (
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/base32"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"brivacoin.local/ibr/internal/meshcontact"
	"brivacoin.local/ibr/internal/peercontact"
)

type testWalletBridge struct {
	mu        sync.Mutex
	endpoints map[string]string
}

func (b *testWalletBridge) Bridge(id, host string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	end := b.endpoints[id+"@"+host]
	if end == "" {
		return "", errors.New("no test service for wallet contact")
	}
	return end, nil
}
func (*testWalletBridge) Forget(string) {}

func testServiceName(id byte) string {
	raw := bytes.Repeat([]byte{id}, 32)
	sum := sha3.Sum256(append(append([]byte(".onion checksum"), raw...), 3))
	host := append(append(raw, sum[:2]...), 3)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(host)) + ".onion"
}

func TestWalletIntroductionsRestoreActualStreamsWithoutSeed(t *testing.T) {
	genesis := strings.Repeat("a", 64)
	book, err := peercontact.Open("", genesis)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	seed, err := New(ctx, Config{Network: "wallet-intro-test", GenesisHash: genesis, AllowPrivate: true, Listen: []string{"/ip4/127.0.0.1/tcp/0"}, ContactBook: book})
	if err != nil {
		t.Fatal(err)
	}
	defer seed.Close()
	seeds := seed.Addresses()
	tunnel := &testWalletBridge{endpoints: map[string]string{}}
	open := func(key byte, path string) (*Node, func()) {
		t.Helper()
		book, err := peercontact.Open(path, genesis)
		if err != nil {
			t.Fatal(err)
		}
		life, cancel := context.WithCancel(ctx)
		n, err := New(life, Config{Network: "wallet-intro-test", GenesisHash: genesis, AllowPrivate: true, RelayOnly: true, ParticipantOnion: true,
			Bootstrap: seeds, Relays: seeds, RetryBootstrap: true, ContactBook: book, Identity: bytes.Repeat([]byte{key}, 32)})
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		end, err := n.ParticipantTarget()
		if err != nil {
			cancel()
			n.Close()
			t.Fatal(err)
		}
		host := testServiceName(key)
		tunnel.mu.Lock()
		tunnel.endpoints[n.ID()+"@"+host] = end
		tunnel.mu.Unlock()
		done := make(chan error, 1)
		go func() { done <- n.RunWalletContacts(life, host, tunnel) }()
		var once sync.Once
		shutdown := func() { once.Do(func() { cancel(); <-done; n.Close() }) }
		t.Cleanup(shutdown)
		return n, shutdown
	}
	a, _ := open(1, filepath.Join(t.TempDir(), "contacts.json"))
	pathB := filepath.Join(t.TempDir(), "contacts.json")
	b, closeB := open(2, pathB)
	await := func(name string, check func() bool) {
		t.Helper()
		deadline := time.Now().Add(50 * time.Second)
		for !check() {
			if time.Now().After(deadline) {
				t.Fatal(name)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	await("seed did not authenticate two wallet introductions", func() bool {
		ca, oka := seed.WalletOnionContact(a.ID())
		cb, okb := seed.WalletOnionContact(b.ID())
		return oka && okb && ca.Hostname == testServiceName(1) && cb.Hostname == testServiceName(2)
	})
	await("wallets did not learn one another via seed", func() bool {
		_, oka := a.WalletOnionContact(b.ID())
		_, okb := b.WalletOnionContact(a.ID())
		return oka && okb
	})
	closeB()
	seed.Close()
	restored, _ := open(2, pathB)
	await("returning wallet could not use the signed route with seed offline", func() bool { return restored.HasWalletOnionConnection(a.ID()) })
	probe, finish := context.WithTimeout(ctx, 5*time.Second)
	defer finish()
	if err := restored.Probe(probe, a.ID()); err != nil {
		t.Fatal(err)
	}
}

func TestColdWalletUsesAnotherPinnedParticipantAfterFirstStops(t *testing.T) {
	root, stop := context.WithCancel(context.Background())
	defer stop()
	gen := strings.Repeat("d", 64)
	br := &testWalletBridge{endpoints: map[string]string{}}
	open := func(k byte, seeds []meshcontact.Seed) (*Node, func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(root)
		book, err := peercontact.Open("", gen)
		if err != nil {
			t.Fatal(err)
		}
		n, err := New(ctx, Config{Network: "test-mesh", GenesisHash: gen, ParticipantOnion: true, RelayOnly: true, AllowPrivate: true, ContactBook: book, Identity: bytes.Repeat([]byte{k}, 32), OnionSeeds: seeds})
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		target, err := n.ParticipantTarget()
		if err != nil {
			t.Fatal(err)
		}
		hostname := testServiceName(k)
		br.mu.Lock()
		br.endpoints[n.ID()+"@"+hostname] = target
		br.mu.Unlock()
		done := make(chan struct{})
		go func() { defer close(done); _ = n.RunWalletContacts(ctx, hostname, br) }()
		closeNode := sync.OnceFunc(func() {
			cancel()
			<-done
			n.Close()
			br.mu.Lock()
			delete(br.endpoints, n.ID()+"@"+hostname)
			br.mu.Unlock()
		})
		t.Cleanup(closeNode)
		return n, closeNode
	}
	first, closeFirst := open(1, nil)
	second, _ := open(2, nil)
	seeds := []meshcontact.Seed{{PeerID: first.ID(), Hostname: testServiceName(1)}, {PeerID: second.ID(), Hostname: testServiceName(2)}}
	closeFirst()
	third, _ := open(3, seeds)
	deadline := time.Now().Add(10 * time.Second)
	for !third.HasWalletOnionConnection(second.ID()) {
		if time.Now().After(deadline) {
			t.Fatal("fresh node did not find alternate participant")
		}
		time.Sleep(10 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(root, 3*time.Second)
	defer cancel()
	if err := third.Probe(ctx, second.ID()); err != nil {
		t.Fatal(err)
	}
}
