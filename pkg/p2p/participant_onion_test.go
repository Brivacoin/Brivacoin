package p2p

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The remote test node's loopback listener stands in for the socket created
// by the destination-specific Tor bridge. A libp2p Noise/TLS handshake still
// has to prove the other end owns the expected identity.
func TestAuthenticatedWalletOnionSocket(t *testing.T) {
	seed, _ := localNode(t, false, nil)
	makeWallet := func() *Node {
		n, err := New(context.Background(), Config{
			Network: "wallet-onion-test", AllowPrivate: true, RelayOnly: true, ParticipantOnion: true,
			Bootstrap: seed.Addresses(), Relays: seed.Addresses(), RetryBootstrap: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		return n
	}
	a, b, other := makeWallet(), makeWallet(), makeWallet()
	end, err := b.ParticipantTarget()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range b.Host().Addrs() {
		if !strings.Contains(h.String(), "/p2p-circuit") {
			t.Fatal("wallet exposed its local listener", h)
		}
	}
	ctx, stop := context.WithTimeout(context.Background(), 8*time.Second)
	defer stop()
	if err := a.ConnectOnionBridge(ctx, b.ID(), end); err != nil {
		t.Fatal(err)
	}
	if !a.HasWalletOnionConnection(b.ID()) || !b.HasWalletOnionConnection(a.ID()) {
		t.Fatal("missing authenticated wallet connection")
	}
	if err := a.Probe(ctx, b.ID()); err != nil {
		t.Fatal(err)
	}
	if err := a.ConnectOnionBridge(ctx, other.ID(), end); err == nil {
		t.Fatal("mismatched wallet was accepted")
	}
	if err := a.ConnectOnionBridge(ctx, b.ID(), "192.0.2.1:34000"); err == nil {
		t.Fatal("non-loopback socket was accepted")
	}
	a.ForgetOnionBridge(b.ID())
	if a.HasWalletOnionConnection(b.ID()) {
		t.Fatal("removed bridge still authorized")
	}
}
