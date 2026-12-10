package p2p

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

// Hold four uploads inside admission. A probe must succeed while the uploads
// are still outstanding, and a fifth data request must wait locally.
func TestParallelPayloadsLeaveRoomForControl(t *testing.T) {
	checkParallelPayloads(t, false)
}

func TestAutoParallelPayloadsLeaveRoomForControl(t *testing.T) {
	checkParallelPayloads(t, true)
}

func checkParallelPayloads(t *testing.T, auto bool) {
	host, vault := localNode(t, true, nil)
	client, _ := localNode(t, false, host.Addresses()[:1])
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if auto {
		ctx = WithFileRoute(ctx, "auto")
	}
	lease := hashData([]byte("lease"))
	data := [4][]byte{bytes.Repeat([]byte("X"), 2*progressChunk+7), bytes.Repeat([]byte("Y"), progressChunk+13), []byte("three"), []byte("four")}
	used := make(map[*sync.Mutex]bool)
	for i := range data {
		for used[host.shardLock(hashData(data[i]))] {
			data[i] = append(data[i], 'Z')
		}
		used[host.shardLock(hashData(data[i]))] = true
	}
	admitted := make(chan struct{}, len(data))
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	host.SetUploadAuthorizer(func(authCtx context.Context, id, leaseID, hash string, size uint32) error {
		if id != client.ID() || leaseID != lease {
			return errors.New("unexpected uploader or lease")
		}
		admitted <- struct{}{}
		select {
		case <-release:
			return nil
		case <-authCtx.Done():
			return authCtx.Err()
		}
	})
	type receipt struct {
		replica Replica
		err     error
		sent    int
	}
	finished := make(chan receipt, len(data))
	for _, body := range data {
		go func() {
			var r receipt
			r.replica, r.err = client.PutForLeaseProgress(ctx, host.ID(), body, lease, func(n int) {
				if n <= 0 || n > progressChunk {
					t.Errorf("bad payload increment %d", n)
				}
				r.sent += n
			})
			finished <- r
		}()
	}
	for range data {
		select {
		case <-admitted:
		case r := <-finished:
			t.Fatalf("admission failed: %v", r.err)
		case <-ctx.Done():
			t.Fatal("four uploads never reached admission together")
		}
	}
	if err := client.Probe(ctx, host.ID()); err != nil {
		t.Fatalf("control stream blocked by bulk traffic: %v", err)
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if _, err := client.PutForLease(canceled, host.ID(), []byte("fifth payload"), lease); !errors.Is(err, context.Canceled) {
		t.Fatalf("fifth stream was not canceled in queue: %v", err)
	}
	unblock()
	var sent int
	for range data {
		r := <-finished
		if r.err != nil || r.replica.PeerID != host.ID() {
			t.Fatalf("missing authenticated receipt: %+v", r)
		}
		sent += r.sent
	}
	if sent != len(data[0])+len(data[1])+len(data[2])+len(data[3]) || vault.Stats().Shards != 4 {
		t.Fatalf("wrong payload accounting, sent %d, stats %+v", sent, vault.Stats())
	}
	for _, body := range data {
		var received int
		got, err := client.FetchProgress(ctx, hashData(body), []Replica{{PeerID: host.ID()}}, func(n int) { received += n })
		if err != nil || !bytes.Equal(got, body) || received != len(body) {
			t.Fatalf("download failed: %v, received %d", err, received)
		}
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	if len(client.outbound) != 0 {
		t.Fatal("outgoing slots not released")
	}
}

func TestFetchPrefersAlreadyConnectedReplica(t *testing.T) {
	live, vault := localNode(t, true, nil)
	cold, _ := localNode(t, true, nil)
	client, _ := localNode(t, false, live.Addresses()[:1])
	body := []byte("encrypted shard")
	hash, err := vault.Put(body)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	replicas := []Replica{cold.replica(cold.h.ID()), live.replica(live.h.ID())}
	got, err := client.Fetch(ctx, hash, replicas)
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("download: %v", err)
	}
	if client.connected(cold.h.ID()) || replicas[0].PeerID != cold.ID() {
		t.Fatal("dialed cold replica or mutated manifest before trying connected holder")
	}
}

func TestPayloadProgressOnPartialRead(t *testing.T) {
	var got int
	err := readPayload(bytes.NewReader(make([]byte, progressChunk+2)), make([]byte, progressChunk+5), func(n int) { got += n })
	if !errors.Is(err, io.ErrUnexpectedEOF) || got != progressChunk+2 {
		t.Fatalf("partial progress %d, err %v", got, err)
	}
}
