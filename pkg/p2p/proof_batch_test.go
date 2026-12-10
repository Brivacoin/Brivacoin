package p2p

import (
	"bytes"
	"context"
	"sync/atomic"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/proof"
	"github.com/libp2p/go-libp2p/core/network"
)

func TestBatchProofTransport(t *testing.T) {
	host, vault := localNode(t, true, nil)
	client, _ := localNode(t, false, host.Addresses()[:1])
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	data := bytes.Repeat([]byte{0xf3}, proof.MaxShardBytes)
	root := proof.MerkleRoot(data)
	hash, err := vault.Put(data)
	if err != nil {
		t.Fatal(err)
	}
	indices := []uint32{1023, 10, 0, 1023}
	check := func(c *Node) {
		t.Helper()
		openings, err := c.RequestProofs(ctx, host.ID(), hash, indices)
		if err != nil || len(openings) != len(indices) {
			t.Fatalf("proofs: %v", err)
		}
		for i, p := range openings {
			if p.Index != indices[i] || !proof.Verify(root, p) {
				t.Fatalf("wrong proof %d", i)
			}
		}
	}
	var streams atomic.Int32
	host.Host().SetStreamHandler(host.protocol, func(s network.Stream) {
		streams.Add(1)
		host.handleStream(s)
	})
	check(host)
	check(client)
	if streams.Load() != 1 {
		t.Fatalf("got %d remote streams, expected only one", streams.Load())
	}
	for _, invalid := range [][]uint32{nil, {1024}, make([]uint32, proof.MaxBatch+1)} {
		if _, err = client.RequestProofs(ctx, host.ID(), hash, invalid); err == nil {
			t.Fatal("invalid proof batch accepted")
		}
	}
	// Emulate an older node. It accepts the existing request format and
	// rejects unknown operations without reading the following frame.
	streams.Store(0)
	host.Host().SetStreamHandler(host.protocol, func(s network.Stream) {
		defer s.Close()
		streams.Add(1)
		var req request
		if readFrame(s, &req) != nil {
			return
		}
		if req.Op != "proof" {
			_ = writeFrame(s, response{Error: "unknown_operation"})
			return
		}
		p, err := proof.Build(data, req.Index)
		if err == nil {
			_ = writeFrame(s, response{OK: true, Hash: hash, Proof: &p})
		}
	})
	check(client)
	if streams.Load() != int32(len(indices)+1) {
		t.Fatal("legacy fallback did not verify each sample")
	}
}

func TestPartialBatchIsNotRetriedAsLegacy(t *testing.T) {
	host, _ := localNode(t, true, nil)
	client, _ := localNode(t, false, host.Addresses()[:1])
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var calls atomic.Int32
	host.Host().SetStreamHandler(host.protocol, func(s network.Stream) {
		defer s.Close()
		calls.Add(1)
		var req request
		var indices []uint32
		if readFrame(s, &req) != nil || readFrame(s, &indices) != nil {
			return
		}
		_ = writeFrame(s, response{OK: true, Hash: req.Hash, Proof: &proof.Proof{Index: 0}})
		_ = writeFrame(s, response{Error: "unknown_operation"})
	})
	if _, err := client.RequestProofs(ctx, host.ID(), hashData([]byte("payload")), []uint32{0, 0}); err == nil || calls.Load() != 1 {
		t.Fatal("partial response accepted or retried via legacy protocol")
	}
}
