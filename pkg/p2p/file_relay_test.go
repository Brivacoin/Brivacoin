package p2p

import (
	"brivacoin.local/ibr/pkg/storage"
	"bytes"
	"context"
	"testing"
	"time"
)

func TestFileRouteRelayAuthenticatedRoundTrip(t *testing.T) {
	hop, _ := localNode(t, false, nil)
	h, v := localNode(t, true, hop.Addresses()[:1])
	c, _ := localNode(t, false, hop.Addresses()[:1])
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for _, n := range []*Node{c, h} {
		n.SetRelayFiles(true)
	}
	if err := h.SetWriteAllowlist([]string{c.ID()}); err != nil {
		t.Fatal(err)
	}
	relay := WithFileRoute(ctx, "relay")
	if _, e := c.Put(relay, h.ID(), []byte("unauthorized relay")); e == nil {
		t.Fatal("relay was not enabled")
	}
	hop.SetRelayFiles(true)
	if e := c.ProbeFileRelay(ctx, h.ID()); e != nil {
		t.Fatal("relay probe", e)
	}
	data := bytes.Repeat([]byte("Z"), storage.ShardSize)
	rep, e := c.Put(relay, h.ID(), data)
	if e != nil || !v.Has(hashData(data)) {
		t.Fatal("relay put", e)
	}
	got, e := c.FetchPuzzlePiece(relay, hashData(data), rep, nil)
	if e != nil || !bytes.Equal(got, data) {
		t.Fatal("relay fetch", e)
	}
	if c.connected(h.h.ID()) {
		t.Fatal("relay opened a sender-to-recipient connection")
	}
	if e := h.SetWriteAllowlist([]string{hop.ID()}); e != nil {
		t.Fatal(e)
	}
	if _, e := c.Put(relay, h.ID(), []byte("wrong identity")); e == nil {
		t.Fatal("relay identity was used for authorization")
	}
	h.SetRelayFiles(false)
	if e := c.ProbeFileRelay(ctx, h.ID()); e == nil {
		t.Fatal("recipient did not opt in")
	}
	hop.SetRelayFiles(false)
}
func TestFileRouteRemovedModesRejected(t *testing.T) {
	h, v := localNode(t, true, nil)
	c, _ := localNode(t, false, h.Addresses()[:1])
	if e := h.SetWriteAllowlist([]string{c.ID()}); e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"direct", "auto-direct", "unknown"} {
		if _, e := c.Put(WithFileRoute(t.Context(), mode), h.ID(), []byte(mode)); e == nil || v.Has(hashData([]byte(mode))) {
			t.Fatal("accepted invalid route", mode)
		}
	}
	for _, n := range []*Node{h, c} {
		for _, p := range n.h.Mux().Protocols() {
			if p == n.protocol+"/lan-offer/1" || p == n.protocol+"/lan-quic/1" {
				t.Fatal("unexpected file handler", p)
			}
		}
	}
	if _, e := c.Put(WithFileRoute(t.Context(), "auto"), h.ID(), []byte("private mesh")); e != nil {
		t.Fatal(e)
	}
}
