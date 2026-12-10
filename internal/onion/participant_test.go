package onion

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

func TestParticipantPerPeerOnionBridge(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	key, _, err := libcrypto.GenerateEd25519Key(bytes.NewReader(bytes.Repeat([]byte{77}, 64)))
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	self := exampleServiceByte(3)
	remote := exampleServiceByte(4)
	p := Participant{Hostname: self, ctx: ctx, tunnel: testRelayDialer{backup: remote}, bridges: make(map[string]contactBridge)}
	for _, invalid := range []string{self, "example.org", "127.0.0.1", remote + ":80"} {
		if _, err := p.Bridge(id.String(), invalid); err == nil {
			t.Fatal("accepted an invalid or self endpoint")
		}
	}
	if _, err := p.Bridge("not-a-peer", remote); err == nil {
		t.Fatal("built a route for an invalid peer")
	}
	addr, err := p.Bridge(id.String(), remote)
	if err != nil || !loopbackEndpoint(addr) {
		t.Fatalf("missing dynamic loopback bridge: %v", err)
	}
	if again, err := p.Bridge(id.String(), remote); err != nil || again != addr {
		t.Fatal("duplicate contact did not reuse existing mapping")
	}
	conn, err := net.DialTimeout("tcp4", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	message := []byte("peer")
	_, err = conn.Write(message)
	var reply [4]byte
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, reply[:]); err != nil || !bytes.Equal(reply[:], message) {
		t.Fatal("expected test stream through the pinned onion route")
	}
	if next, err := p.Bridge(id.String(), exampleServiceByte(6)); err != nil || next == addr {
		t.Fatal("signed endpoint rotation did not replace original mapping")
	}
	p.Forget(id.String())
	if len(p.bridges) != 0 {
		t.Fatal("expired route remains in bridge table")
	}
	cancel()
	if _, err := p.Bridge(id.String(), remote); err == nil {
		t.Fatal("bridge accepted after shutdown")
	}
}

func TestParticipantRejectsNonPrivateTargetsBeforeStartingTor(t *testing.T) {
	for _, invalid := range []string{"example.com:9000", "192.0.2.1:80", RelayAddress, BridgeAddress, "0.0.0.0:1"} {
		if _, err := StartParticipant(context.Background(), t.TempDir(), invalid); err == nil {
			t.Fatalf("accepted target %q", invalid)
		}
	}
}
