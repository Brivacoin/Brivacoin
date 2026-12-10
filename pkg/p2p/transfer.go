package p2p

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/storage"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

const (
	// ParallelShardStreams bounds data operations per remote peer.
	ParallelShardStreams = 4
	progressChunk        = 64 << 10
)

type outboundGate struct {
	data, control chan struct{}
	refs          int
}

// A slow upload must not block a proof or liveness check. Bound the number
// of payloads in flight independently from the queue of control requests.
func (n *Node) acquireOutgoing(ctx context.Context, id peer.ID, control bool) (func(), error) {
	n.mu.Lock()
	if n.closing {
		n.mu.Unlock()
		return nil, errors.New("node is closing")
	}
	g := n.outbound[id]
	if g == nil {
		if len(n.outbound) >= maxCandidates {
			n.mu.Unlock()
			return nil, errors.New("too many concurrent destinations")
		}
		g = &outboundGate{data: make(chan struct{}, ParallelShardStreams), control: make(chan struct{}, 1)}
		n.outbound[id] = g
	}
	g.refs++
	n.mu.Unlock()
	releaseRef := func() {
		n.mu.Lock()
		g.refs--
		if g.refs == 0 {
			delete(n.outbound, id)
		}
		n.mu.Unlock()
	}
	token := g.data
	if control {
		token = g.control
	}
	select {
	case token <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-token; releaseRef() }) }, nil
	case <-ctx.Done():
		releaseRef()
		return nil, ctx.Err()
	case <-n.ctx.Done():
		releaseRef()
		return nil, n.ctx.Err()
	}
}

func (n *Node) open(ctx context.Context, rawID string) (network.Stream, func(), error) {
	return n.openLane(ctx, rawID, false)
}

func (n *Node) openLane(ctx context.Context, rawID string, control bool) (network.Stream, func(), error) {
	id, err := peer.Decode(rawID)
	if err != nil {
		return nil, nil, errors.New("invalid peer ID")
	}
	if id == n.h.ID() {
		return nil, nil, errors.New("remote operation cannot target this node")
	}
	if control || FileRoute(ctx) == "tor" {
		if err := n.discovery.resolve(ctx, id); err != nil {
			return nil, nil, err
		}
	}
	release, err := n.acquireOutgoing(ctx, id, control)
	if err != nil {
		return nil, nil, err
	}
	ok := false
	defer func() {
		if !ok {
			release()
		}
	}()
	var s network.Stream
	if !control && FileRoute(ctx) != "tor" {
		s, err = n.openRoutedFileStream(ctx, id)
	} else {
		s, err = n.OpenStream(ctx, id, n.protocol)
	}
	if err != nil {
		return nil, nil, err
	}
	deadline := time.Now().Add(n.ShardTimeout())
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err = s.SetDeadline(deadline); err != nil {
		_ = s.Reset()
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = s.Reset() })
	cleanup := func() { stop(); _ = s.Close(); release() }
	ok = true
	return s, cleanup, nil
}

// Put requires a durable acknowledgement from a particular peer. A successful
// transport write alone is never treated as a replica.
func (n *Node) Put(ctx context.Context, peerID string, data []byte) (Replica, error) {
	return n.PutForLease(ctx, peerID, data, "")
}

// PutForLease carries a funded, registered lease ID. The host checks it with the
// pinned laboratory authority before accepting any ciphertext.
func (n *Node) PutForLease(ctx context.Context, peerID string, data []byte, leaseID string) (Replica, error) {
	return n.PutForLeaseProgress(ctx, peerID, data, leaseID, nil)
}

// PutForLeaseProgress reports payload bytes written, excluding the handshake
// and receipt. Only a successful return proves the remote durable write.
func (n *Node) PutForLeaseProgress(ctx context.Context, peerID string, data []byte, leaseID string, onBytes func(int)) (Replica, error) {
	replica, _, err := n.PutForLeaseTimed(ctx, peerID, data, leaseID, onBytes)
	return replica, err
}

// ShardTiming records one attempt. Zero duration means the phase did not
// start. Write measures blocking local writes, which may finish before the
// host receives the bytes. Receipt includes any outstanding transport delay.
type ShardTiming struct {
	Open, Admission, Write, Receipt time.Duration
	FailureStage                    int64 // 0 success, 1 open, 2 admission, 3 payload, 4 receipt
}

// PutForLeaseTimed uses the same wire protocol and authorization checks as
// PutForLeaseProgress and measures one attempt per shard.
func (n *Node) PutForLeaseTimed(ctx context.Context, peerID string, data []byte, leaseID string, onBytes func(int)) (Replica, ShardTiming, error) {
	timing := ShardTiming{FailureStage: 1}
	if leaseID != "" && !validHash(leaseID) {
		return Replica{}, timing, errors.New("invalid lease id")
	}
	if len(data) == 0 || len(data) > storage.ShardSize {
		return Replica{}, timing, errors.New("invalid shard size")
	}
	hash := hashData(data)
	started := time.Now()
	s, close, err := n.open(ctx, peerID)
	timing.Open = max(time.Nanosecond, time.Since(started))
	if err != nil {
		return Replica{}, timing, err
	}
	defer close()

	timing.FailureStage = 2
	started = time.Now()
	var ready response
	if err = writeFrame(s, request{Version: wireVersion, Op: "put", Hash: hash, Size: uint32(len(data)), LeaseID: leaseID}); err == nil {
		err = readFrame(s, &ready)
	}
	timing.Admission = max(time.Nanosecond, time.Since(started))
	if err != nil {
		return Replica{}, timing, err
	}
	if !ready.OK {
		return Replica{}, timing, fmt.Errorf("host rejected upload: %s", ready.Error)
	}

	timing.FailureStage = 3
	started = time.Now()
	err = n.writeBulk(ctx, s, data, onBytes)
	timing.Write = max(time.Nanosecond, time.Since(started))
	if err != nil {
		return Replica{}, timing, err
	}

	timing.FailureStage = 4
	started = time.Now()
	var receipt response
	err = readFrame(s, &receipt)
	timing.Receipt = max(time.Nanosecond, time.Since(started))
	if err != nil {
		return Replica{}, timing, err
	}
	if !receipt.OK || receipt.Hash != hash || receipt.Size != uint32(len(data)) {
		return Replica{}, timing, errors.New("host did not acknowledge the exact shard")
	}
	timing.FailureStage = 0
	id, _ := peer.Decode(peerID)
	return n.replica(id), timing, nil
}

// Replicate stores a ciphertext shard on exactly three or four distinct remote
// peer IDs. Partial acknowledgements are returned with an error so callers can
// persist and repair them rather than mistakenly reporting full redundancy.
func (n *Node) Replicate(ctx context.Context, data []byte, copies int) ([]Replica, error) {
	if copies < 1 || copies > 4 {
		return nil, errors.New("redundancy must be between 1 and 4")
	}
	if len(data) == 0 || len(data) > storage.ShardSize {
		return nil, errors.New("invalid shard size")
	}
	peers, err := n.Discover(ctx)
	if err != nil {
		return nil, err
	}
	if len(peers) < copies {
		return nil, fmt.Errorf("need %d distinct storage peers; discovered %d", copies, len(peers))
	}
	var stored []Replica
	var lastErr error
	for _, info := range peers {
		if ctx.Err() != nil {
			return stored, ctx.Err()
		}
		replica, e := n.Put(ctx, info.ID.String(), data)
		if e != nil {
			lastErr = e
			continue
		}
		stored = append(stored, replica)
		if len(stored) == copies {
			return stored, nil
		}
	}
	return stored, fmt.Errorf("insufficient acknowledged replicas: %d of %d: %w", len(stored), copies, lastErr)
}

// Divide the payload, never the framing, into bounded progress updates.
// With no observer, preserve the transport's native write size.
func writePayload(w io.Writer, data []byte, onBytes func(int)) error {
	if onBytes == nil {
		return writeAll(w, data)
	}
	for len(data) > 0 {
		n, err := w.Write(data[:min(progressChunk, len(data))])
		if n < 0 || n > min(progressChunk, len(data)) {
			return io.ErrShortWrite
		}
		if n > 0 {
			onBytes(n)
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func readPayload(r io.Reader, data []byte, onBytes func(int)) error {
	if onBytes == nil {
		_, err := io.ReadFull(r, data)
		return err
	}
	for len(data) > 0 {
		n, err := io.ReadFull(r, data[:min(progressChunk, len(data))])
		if n > 0 {
			onBytes(n)
			data = data[n:]
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (n *Node) fetchOne(ctx context.Context, hash, peerID string) ([]byte, error) {
	return n.fetchOneProgress(ctx, hash, peerID, nil)
}

func (n *Node) fetchOneProgress(ctx context.Context, hash, peerID string, onBytes func(int)) ([]byte, error) {
	if peerID == n.ID() && n.vault != nil {
		return n.vault.Get(hash)
	}
	s, close, err := n.open(ctx, peerID)
	if err != nil {
		return nil, err
	}
	defer close()
	if err = writeFrame(s, request{Version: wireVersion, Op: "get", Hash: hash}); err != nil {
		return nil, err
	}
	var reply response
	if err = readFrame(s, &reply); err != nil {
		return nil, err
	}
	if !reply.OK {
		return nil, errors.New("host could not retrieve shard")
	}
	if reply.Hash != hash || reply.Size == 0 || reply.Size > storage.ShardSize {
		return nil, errors.New("invalid shard response")
	}
	data := make([]byte, reply.Size)
	if err = readPayload(s, data, onBytes); err != nil {
		return nil, err
	}
	if hashData(data) != hash {
		return nil, errors.New("downloaded shard hash mismatch")
	}
	return data, nil
}

// Fetch tries the encrypted manifest's replica set, then signed peer-exchange hosts.
// Every received ciphertext is verified against the requested SHA-256 hash.
func (n *Node) Fetch(ctx context.Context, hash string, replicas []Replica) ([]byte, error) {
	return n.FetchProgress(ctx, hash, replicas, nil)
}

const (
	fetchHedgeDelay   = 900 * time.Millisecond
	fetchRotateDelay  = 3 * time.Second
	fetchStallLimit   = 15 * time.Second
	maxDiscoveryReads = 8
)

// FetchProgress reports the furthest received offset once per shard, even
// when a stalled transfer is retried. Only the caller invokes onBytes.
// There are at most two simultaneous shard buffers and one discovery round.
func (n *Node) FetchProgress(parent context.Context, hash string, replicas []Replica, onBytes func(int)) ([]byte, error) {
	if !validHash(hash) {
		return nil, errors.New("invalid shard hash")
	}
	if err := parent.Err(); err != nil {
		return nil, err
	}
	if err := n.Remember(replicas); err != nil {
		return nil, err
	}
	seen := make(map[peer.ID]bool)
	var live, cold []peer.ID
	for _, r := range replicas {
		id, _ := peer.Decode(r.PeerID) // validated by Remember
		if seen[id] {
			continue
		}
		seen[id] = true
		if id == n.h.ID() {
			if n.vault != nil {
				if data, err := n.vault.Get(hash); err == nil {
					return data, nil
				}
			}
		} else if n.connected(id) {
			live = append(live, id)
		} else {
			cold = append(cold, id)
		}
	}
	queue := append(live, cold...)
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	type attempt struct {
		last time.Time
		stop context.CancelFunc
	}
	type event struct {
		from   *attempt
		offset int
		data   []byte
	}
	active := make(map[*attempt]bool)
	events := make(chan event)
	start := func(id peer.ID) {
		run, stop := context.WithCancel(ctx)
		a := &attempt{time.Now(), stop}
		active[a] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer stop()
			offset := 0
			data, err := n.fetchOneProgress(run, hash, id.String(), func(n int) {
				offset += n
				select {
				case events <- event{from: a, offset: offset}:
				case <-run.Done():
				}
			})
			if err != nil {
				data = nil
			}
			select {
			case events <- event{from: a, data: data}:
			case <-ctx.Done():
			}
		}()
	}
	// A manifest can be stale after repair. Try a bounded shuffled sample
	// of signed storage hints, preferring connected peers, without waiting
	// for a cold discovery round to finish before using cached candidates.
	left := maxDiscoveryReads
	addHints := func(hints []peer.AddrInfo) {
		var ready, offline []peer.ID
		for _, p := range hints {
			if seen[p.ID] || p.ID == n.h.ID() {
				continue
			}
			seen[p.ID] = true
			if n.connected(p.ID) {
				ready = append(ready, p.ID)
			} else {
				offline = append(offline, p.ID)
			}
		}
		all := append(ready, offline...)
		take := min(left, len(all))
		queue = append(queue, all[:take]...)
		left -= take
	}
	var discovery chan []peer.AddrInfo
	checkedCache, refreshed := false, false
	tick := time.NewTicker(fetchHedgeDelay / 3)
	defer tick.Stop()
	reported := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		now := time.Now()
		var oldest, newest *attempt
		for a := range active {
			if oldest == nil || a.last.Before(oldest.last) {
				oldest = a
			}
			if newest == nil || a.last.After(newest.last) {
				newest = a
			}
		}
		noProgress := newest == nil || now.Sub(newest.last) >= fetchHedgeDelay
		if len(queue) == 0 && (newest == nil || now.Sub(newest.last) >= fetchRotateDelay) {
			if !checkedCache {
				checkedCache = true
				addHints(n.discovery.candidates(true))
			}
			if len(queue) == 0 && !refreshed && left > 0 {
				refreshed = true
				discovery = make(chan []peer.AddrInfo, 1)
				wg.Add(1)
				go func(out chan<- []peer.AddrInfo) {
					defer wg.Done()
					probe, stop := context.WithTimeout(ctx, 5*time.Second)
					defer stop()
					peers, _ := n.Discover(probe)
					out <- peers
				}(discovery)
			}
		}
		if oldest != nil && (now.Sub(oldest.last) >= fetchStallLimit ||
			len(active) == 2 && len(queue) > 0 && noProgress && now.Sub(oldest.last) >= fetchRotateDelay) {
			oldest.stop()
		}
		if len(queue) > 0 && len(active) < 2 && noProgress {
			start(queue[0])
			queue = queue[1:]
		}
		if len(active) == 0 && len(queue) == 0 && discovery == nil {
			return nil, errors.New("no online peer returned a valid shard")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-tick.C:
		case peers := <-discovery:
			discovery = nil
			addHints(peers)
		case e := <-events:
			if e.offset == 0 {
				delete(active, e.from)
				if e.data != nil {
					return e.data, nil
				}
				continue
			}
			e.from.last = time.Now()
			if e.offset > reported {
				if onBytes != nil {
					onBytes(e.offset - reported)
				}
				reported = e.offset
			}
		}
	}
}

// Probe tests the actual authenticated application stream, not advertisement presence.
func (n *Node) Probe(ctx context.Context, peerID string) error {
	if peerID == n.ID() {
		return nil
	}
	s, close, err := n.openLane(ctx, peerID, true)
	if err != nil {
		return err
	}
	defer close()
	if err = writeFrame(s, request{Version: wireVersion, Op: "probe"}); err != nil {
		return err
	}
	var reply response
	if err = readFrame(s, &reply); err != nil {
		return err
	}
	if !reply.OK {
		return errors.New("peer probe rejected")
	}
	return nil
}

// RequestProof returns a Merkle opening. The caller MUST check the previously
// committed Merkle root, exact index/length, unpredictable challenge ID, deadline
// and authenticated host binding before recording any credit.
func (n *Node) RequestProof(ctx context.Context, peerID, hash string, index uint32) (proof.Proof, error) {
	if !validHash(hash) || index >= storage.ShardSize/proof.LeafSize {
		return proof.Proof{}, errors.New("invalid proof request")
	}
	if peerID == n.ID() && n.vault != nil {
		data, err := n.vault.Get(hash)
		if err != nil {
			return proof.Proof{}, err
		}
		return proof.Build(data, index)
	}
	s, close, err := n.openLane(ctx, peerID, true)
	if err != nil {
		return proof.Proof{}, err
	}
	defer close()
	if err = writeFrame(s, request{Version: wireVersion, Op: "proof", Hash: hash, Index: index}); err != nil {
		return proof.Proof{}, err
	}
	var reply response
	if err = readFrame(s, &reply); err != nil {
		return proof.Proof{}, err
	}
	if !reply.OK || reply.Hash != hash || reply.Proof == nil || reply.Proof.Index != index {
		return proof.Proof{}, errors.New("invalid proof response")
	}
	return *reply.Proof, nil
}

// RequestProofs obtains all samples in one round trip and one vault read.
// As with RequestProof, the verifier checks the pinned root and byte count.
func (n *Node) RequestProofs(ctx context.Context, peerID, hash string, indices []uint32) ([]proof.Proof, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validHash(hash) || len(indices) == 0 || len(indices) > proof.MaxBatch {
		return nil, errors.New("invalid proof batch")
	}
	for _, index := range indices {
		if index >= storage.ShardSize/proof.LeafSize {
			return nil, errors.New("invalid proof index")
		}
	}
	if peerID == n.ID() && n.vault != nil {
		data, err := n.vault.Get(hash)
		if err != nil {
			return nil, err
		}
		return proof.BuildBatch(data, indices)
	}
	openings, err := n.remoteProofs(ctx, peerID, hash, indices)
	if !errors.Is(err, errOldProofPeer) {
		return openings, err
	}
	// Release the batch control lane before opening legacy requests. A
	// malformed or partial reply never triggers the compatibility fallback.
	openings = make([]proof.Proof, len(indices))
	for i, index := range indices {
		openings[i], err = n.RequestProof(ctx, peerID, hash, index)
		if err != nil {
			return nil, err
		}
	}
	return openings, nil
}

var errOldProofPeer = errors.New("peer does not support batched proofs")

func (n *Node) remoteProofs(ctx context.Context, peerID, hash string, indices []uint32) ([]proof.Proof, error) {
	s, close, err := n.openLane(ctx, peerID, true)
	if err != nil {
		return nil, err
	}
	defer close()
	var req bytes.Buffer
	if err = writeFrame(&req, request{Version: wireVersion, Op: "proofs", Hash: hash, Size: uint32(len(indices))}); err != nil {
		return nil, err
	}
	if err = writeFrame(&req, indices); err != nil {
		return nil, err
	}
	if err = writeAll(s, req.Bytes()); err != nil {
		return nil, err
	}
	out := make([]proof.Proof, len(indices))
	for i, index := range indices {
		var reply response
		if err = readFrame(s, &reply); err != nil {
			return nil, err
		}
		if i == 0 && !reply.OK && reply.Error == "unknown_operation" {
			return nil, errOldProofPeer
		}
		if !reply.OK || reply.Hash != hash || reply.Proof == nil || reply.Proof.Index != index {
			return nil, errors.New("invalid proof batch response")
		}
		out[i] = *reply.Proof
	}
	return out, nil
}
