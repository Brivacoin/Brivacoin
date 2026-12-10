package chainnet

import (
	"encoding/binary"
	"github.com/libp2p/go-libp2p/core/peer"
	"testing"
)

// The directory is synthetic: no million-node network is created.
func TestPeerWindowBoundedRotation(t *testing.T) {
	live := make([]peer.ID, 1_000_000)
	for i := range live {
		raw := [6]byte{0, 4}
		binary.BigEndian.PutUint32(raw[2:], uint32(i))
		live[i] = peer.ID(raw[:])
	}
	var w peerWindow
	w.remember(1, live[len(live)-1].String())
	seen := map[string]bool{}
	queries := 0
	connected := func(id peer.ID) bool { queries++; return id == live[len(live)-1] }
	for range 5 {
		items := w.sample(live, 12, 3, connected)
		if len(items) != 12 || items[0].id != live[len(live)-1].String() {
			t.Fatalf("lost known signer or exceeded fanout: %v", items)
		}
		for _, m := range items[1:] {
			if seen[m.id] || m.id == items[0].id {
				t.Fatal("repeated observer or signer")
			}
			seen[m.id] = true
		}
	}
	if queries != 5 {
		t.Fatal("unbounded lookup count", queries)
	}
	if n := len(w.sample(live[:2], 12, 3, func(peer.ID) bool { return false })); n != 2 {
		t.Fatalf("stale signer retained after disconnect: %d", n)
	}
	if len(w.sample(nil, 12, 3, connected)) != 0 || len(w.sample(live, 0, 3, connected)) != 0 {
		t.Fatal("invalid sampling bounds")
	}
}

func TestPairPeerWindowAfterRecovery(t *testing.T) {
	var w peerWindow
	var live []peer.ID
	for i := range 160 {
		id := peer.ID([]byte{0, 1, byte(i)})
		live = append(live, id)
		w.remember(uint16(i), id.String())
	}
	// All 160 TCP links still exist but only two seats survived.
	if got := w.sample(live, 14, 2, func(peer.ID) bool { return true }); len(got) != 14 || len(w.seats) != 2 {
		t.Fatal("stale roster hid new voting peers", len(got), len(w.seats))
	}
}
