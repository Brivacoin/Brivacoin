package p2p

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"brivacoin.local/ibr/internal/meshcontact"
	"brivacoin.local/ibr/internal/peercontact"
)

func TestColdJoinThirdContactWhileTwoSeedsStall(t *testing.T) {
	gen := strings.Repeat("d", 64)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	open := func(seeds []meshcontact.Seed) *Node {
		book, err := peercontact.Open("", gen)
		if err != nil {
			t.Fatal(err)
		}
		n, err := New(ctx, Config{Network: "test-cold-join", GenesisHash: gen, ParticipantOnion: true, RelayOnly: true, AllowPrivate: true, ContactBook: book, OnionSeeds: seeds})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		return n
	}
	bridges := &testWalletBridge{endpoints: map[string]string{}}
	var targets []meshcontact.Seed
	for i := 0; i < 3; i++ {
		n := open(nil)
		host := testServiceName(byte(i + 1))
		targets = append(targets, meshcontact.Seed{PeerID: n.ID(), Hostname: host})
		endpoint, err := n.ParticipantTarget()
		if err != nil {
			t.Fatal(err)
		}
		if i < 2 {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			endpoint = listener.Addr().String()
		}
		bridges.endpoints[n.ID()+"@"+host] = endpoint
	}
	client := open(targets)
	done := make(chan error, 1)
	go func() { done <- client.RunWalletContacts(ctx, testServiceName(4), bridges) }()
	defer func() { cancel(); <-done }()
	for !client.HasWalletOnionConnection(targets[2].PeerID) {
		select {
		case <-ctx.Done():
			t.Fatal("two sleeping contacts prevented a third live connection")
		case <-time.After(20 * time.Millisecond):
		}
	}
	id := targets[2].PeerID
	if !client.renewWalletBridge(id, time.Now().Add(9*time.Minute)) {
		t.Fatal("live route not renewed")
	}
	if !client.renewWalletBridge(id, time.Now().Add(11*time.Minute)) {
		t.Fatal("route expired despite refresh")
	}
	client.ForgetOnionBridge(id)
	if client.renewWalletBridge(id, time.Now()) {
		t.Fatal("revoked contact reinstated")
	}
}
