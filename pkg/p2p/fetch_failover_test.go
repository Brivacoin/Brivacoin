package p2p

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
)

// Return a valid header and the first chunk, then wait for the client to
// cancel the stalled stream. The next replica must not pay for that delay.
func stallFirstChunk(host *Node, body []byte) *atomic.Int32 {
	requests := new(atomic.Int32)
	host.Host().SetStreamHandler(host.protocol, func(s network.Stream) {
		defer s.Close()
		_ = s.SetDeadline(time.Now().Add(10 * time.Second))
		var req request
		if readFrame(s, &req) != nil || req.Op != "get" {
			return
		}
		requests.Add(1)
		if writeFrame(s, response{OK: true, Hash: req.Hash, Size: uint32(len(body))}) != nil {
			return
		}
		if writeAll(s, body[:progressChunk]) != nil {
			return
		}
		var one [1]byte
		_, _ = s.Read(one[:])
	})
	return requests
}

func TestFetchHedgesStalledReadWithoutDuplicateProgress(t *testing.T) {
	slow, _ := localNode(t, true, nil)
	fast, vault := localNode(t, true, nil)
	client, _ := localNode(t, false, slow.Addresses()[:1])
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Connect(ctx, fast.Addresses()[0]); err != nil {
		t.Fatal(err)
	}
	body := bytes.Repeat([]byte{0x54}, 3*progressChunk+21)
	h, err := vault.Put(body)
	if err != nil {
		t.Fatal(err)
	}
	calls := stallFirstChunk(slow, body)
	reps := []Replica{slow.replica(slow.h.ID()), slow.replica(slow.h.ID()), fast.replica(fast.h.ID())}
	var counted int
	start := time.Now()
	got, err := client.FetchProgress(ctx, h, reps, func(n int) {
		if n <= 0 || n > progressChunk {
			t.Fatalf("unexpected increment %d", n)
		}
		counted += n
	})
	if err != nil || !bytes.Equal(got, body) || counted != len(body) || calls.Load() != 1 {
		t.Fatalf("read %d bytes, counted %d, stalled requests %d, err %v", len(got), counted, calls.Load(), err)
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	if len(client.outbound) != 0 {
		t.Fatal("stalled request was left running")
	}
	t.Logf("alternate holder recovered %d bytes after %s, counted once", counted, time.Since(start))
}

func TestFetchCancelJoinsWorkers(t *testing.T) {
	host, _ := localNode(t, true, nil)
	client, _ := localNode(t, false, host.Addresses()[:1])
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	body := bytes.Repeat([]byte{1}, progressChunk*2)
	stallFirstChunk(host, body)
	counted := 0
	_, err := client.FetchProgress(ctx, hashData(body), []Replica{host.replica(host.h.ID())}, func(n int) { counted += n; cancel() })
	if !errors.Is(err, context.Canceled) || counted != progressChunk {
		t.Fatalf("expected cancellation after one chunk, got %v, counted %d", err, counted)
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	if len(client.outbound) != 0 {
		t.Fatal("canceled request escaped FetchProgress")
	}
}

func TestFetchFindsReplacementOutsideManifest(t *testing.T) {
	original, _ := localNode(t, true, nil)
	newHolder, vault := localNode(t, true, nil)
	client, _ := localNode(t, false, original.Addresses()[:1])
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Connect(ctx, newHolder.Addresses()[0]); err != nil {
		t.Fatal(err)
	}
	body := []byte("repaired ciphertext")
	h, err := vault.Put(body)
	if err != nil {
		t.Fatal(err)
	}
	got, err := client.Fetch(ctx, h, []Replica{original.replica(original.h.ID())})
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("replacement holder was not found: %v", err)
	}
}
