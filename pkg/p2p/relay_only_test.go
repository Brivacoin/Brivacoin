package p2p

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	relay "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	ma "github.com/multiformats/go-multiaddr"
)

// Exercise a real reservation and shard-protocol stream with no direct
// participant listening socket. The operator is a loopback stand-in for one
// public Linux or Tor-bridged server.
func TestRelayOnlyPeersCanProbeWithoutExposingDirectRoutes(t *testing.T) {
	operator, _ := localNode(t, false, nil)
	service, err := relay.New(operator.Host(), relay.WithReservationAddressFilter(func(a ma.Multiaddr) bool { return true }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func(){ _ = service.Close() })
	seeds := operator.Addresses()
	makeNode := func() *Node {
		n, err := New(context.Background(), Config{Network: "integration-v2", AllowPrivate: true,
			RelayOnly: true, Bootstrap: seeds, Relays: seeds, RetryBootstrap: true, CachePath: filepath.Join(t.TempDir(), "routes.json")})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func(){ _ = n.Close() })
		return n
	}
	left, right := makeNode(), makeNode()
	limit := time.Now().Add(30 * time.Second)
	for len(left.Addresses()) == 0 || len(right.Addresses()) == 0 {
		if time.Now().After(limit) {
			t.Fatal("no circuit reservation")
		}
		time.Sleep(50*time.Millisecond)
	}
	for _, n := range []*Node{left, right} {
		for _, a := range n.Host().Addrs() {
			if !n.relayPaths.isCircuit(a) {
				t.Fatalf("Identify address is not a pinned circuit: %s", a)
			}
		}
		for _, a := range n.Host().Network().ListenAddresses() {
			if _, err := a.ValueForProtocol(ma.P_TCP); err == nil {
				t.Fatal("participant opened a direct TCP listener")
			}
		}
	}
	ctx, stop := context.WithTimeout(context.Background(), 20 * time.Second)
	defer stop()
	if err = left.Remember([]Replica{{PeerID: right.ID(), Addresses: right.Addresses()}}); err != nil {
		t.Fatal(err)
	}
	if err = left.Probe(ctx, right.ID()); err != nil {
		t.Fatal(err)
	}
	for _, c := range left.Host().Network().ConnsToPeer(right.Host().ID()) {
		if !c.Stat().Limited || !strings.Contains(c.RemoteMultiaddr().String(), "/p2p-circuit") {
			t.Fatal("private test used a direct connection")
		}
	}
	info, err := parseAddress(seeds[0], true)
	if err != nil {
		t.Fatal(err)
	}
	if left.relayPaths.InterceptAddrDial(right.Host().ID(), info.Addrs[0]) {
		t.Fatal("participant could directly dial a non-operator on a pinned operator address")
	}
}
