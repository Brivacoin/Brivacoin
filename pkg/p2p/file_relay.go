package p2p

import (
	"context"
	"errors"
	"io"
	"net"
	"time"

	"brivacoin.local/ibr/pkg/storage"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/libp2p/go-libp2p/core/sec"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
)

type fileRouteKey struct{}

// Route selection applies only to data streams, never to ledger/consensus RPCs.
// Explicit modes fail closed. Private Auto cannot initiate any QUIC connections.
func WithFileRoute(ctx context.Context, mode string) context.Context {
	return context.WithValue(ctx, fileRouteKey{}, mode)
}
func FileRoute(ctx context.Context) string {
	v, _ := ctx.Value(fileRouteKey{}).(string)
	if v == "" {
		return "tor"
	}
	return v
}
func (n *Node) openRoutedFileStream(ctx context.Context, id peer.ID) (network.Stream, error) {
	switch FileRoute(ctx) {
	case "relay":
		return n.openFileRelay(ctx, id, false)
	case "auto":
		// Prefer the established one-hop private mesh. If the destination
		// is no longer attached, try a consenting intermediate before redial.
		connected := n.connected(id)
		if connected {
			c, cancel := context.WithTimeout(ctx, 5*time.Second)
			s, e := n.OpenStream(network.WithNoDial(c, "existing private file connection"), id, n.protocol)
			cancel()
			if e == nil {
				return s, nil
			}
		}
		if s, e := n.openFileRelay(ctx, id, false); e == nil {
			return s, nil
		}
		if e := n.discovery.resolve(ctx, id); e != nil {
			return nil, e
		}
		return n.OpenStream(ctx, id, n.protocol)
	default:
		return nil, errors.New("invalid file route")
	}
}

// Use a single consenting third node. Neither endpoint advertises direct
// addresses to the relay. The relay can see endpoint IDs and byte counts.
// Only already-connected mesh peers are eligible; no arbitrary IP dialing.
type fileRelay struct {
	ctx  context.Context
	stop context.CancelFunc
	jobs chan struct{}
}
type relayTarget struct {
	Peer string `json:"peer"`
}
type relayMessage struct {
	Probe bool `json:"probe"`
	Ready bool `json:"ready"`
}

func (n *Node) relayHopID() protocol.ID { return n.protocol + "/file-hop/1" }
func (n *Node) relayEndID() protocol.ID { return n.protocol + "/file-end/1" }

func (n *Node) SetRelayFiles(enable bool) {
	n.relayMu.Lock()
	defer n.relayMu.Unlock()
	if !enable {
		if old := n.relayFiles.Swap(nil); old != nil {
			old.stop()
			n.h.RemoveStreamHandler(n.relayHopID())
			n.h.RemoveStreamHandler(n.relayEndID())
		}
		return
	}
	if n.ctx.Err() != nil || n.relayFiles.Load() != nil {
		return
	}
	ctx, cancel := context.WithCancel(n.ctx)
	r := &fileRelay{ctx, cancel, make(chan struct{}, ParallelShardStreams)}
	n.relayFiles.Store(r)
	n.h.SetStreamHandler(n.relayHopID(), func(in network.Stream) { n.forwardFile(r, in) })
	n.h.SetStreamHandler(n.relayEndID(), func(in network.Stream) { n.acceptRelayedFile(r, in) })
}

// A forwarding peer also yields to its own rewards and wallet traffic.
type relayWriter struct {
	n   *Node
	ctx context.Context
	w   io.Writer
}

func (w relayWriter) Write(b []byte) (int, error) {
	if e := w.n.writeBulk(w.ctx, w.w, b, nil); e != nil {
		return 0, e
	}
	return len(b), nil
}
func (n *Node) forwardFile(r *fileRelay, in network.Stream) {
	if r.ctx.Err() != nil {
		_ = in.Reset()
		return
	}
	select {
	case r.jobs <- struct{}{}:
		defer func() { <-r.jobs }()
	default:
		_ = in.Reset()
		return
	}
	defer in.Close()
	stopIn := context.AfterFunc(r.ctx, func() { _ = in.Reset() })
	defer stopIn()
	end := time.Now().Add(n.ShardTimeout())
	if in.SetDeadline(end) != nil {
		return
	}
	var target relayTarget
	if readFrame(in, &target) != nil || len(target.Peer) > 128 {
		return
	}
	id, e := peer.Decode(target.Peer)
	source := in.Conn().RemotePeer()
	if e != nil || id == source || id == n.h.ID() || !n.connected(id) {
		return
	}
	c, cancel := context.WithTimeout(r.ctx, 6*time.Second)
	defer cancel()
	out, e := n.OpenStream(network.WithNoDial(c, "one file hop between connected peers"), id, n.relayEndID())
	if e != nil {
		return
	}
	defer out.Close()
	stopOut := context.AfterFunc(r.ctx, func() { _ = out.Reset() })
	defer stopOut()
	if out.SetDeadline(end) != nil || writeFrame(out, relayTarget{source.String()}) != nil {
		return
	}
	// Exactly one encrypted shard and bounded framing in each direction.
	// Half-close each side so the last durable receipt reaches the sender.
	done := make(chan struct{}, 2)
	pump := func(dst, src network.Stream) {
		const limit = storage.ShardSize + 128<<10
		count, e := io.Copy(relayWriter{n, r.ctx, dst}, io.LimitReader(src, limit))
		if e != nil || count >= limit {
			_ = src.Reset()
			_ = dst.Reset()
		} else {
			_ = dst.CloseWrite()
		}
		done <- struct{}{}
	}
	go pump(in, out)
	pump(out, in)
	<-done
	<-done
}

// An independent end-to-end Noise session binds both IDs to this genesis.
// The host authorizes the uploader's authenticated ID, never a relay claim.
type streamSocket struct{ network.Stream }

func (streamSocket) LocalAddr() net.Addr  { return &net.TCPAddr{} }
func (streamSocket) RemoteAddr() net.Addr { return &net.TCPAddr{} }

type relayedStream struct {
	network.Stream
	secure sec.SecureConn
}

func (s *relayedStream) Read(p []byte) (int, error)  { return s.secure.Read(p) }
func (s *relayedStream) Write(p []byte) (int, error) { return s.secure.Write(p) }
func (s *relayedStream) Close() error                { return s.secure.Close() }

type relayConn struct {
	network.Conn
	id peer.ID
}

func (c relayConn) RemotePeer() peer.ID     { return c.id }
func (s *relayedStream) Conn() network.Conn { return relayConn{s.Stream.Conn(), s.secure.RemotePeer()} }

func (n *Node) secureFileStream(ctx context.Context, raw network.Stream, id peer.ID, inbound bool) (*relayedStream, error) {
	t, e := noise.New(noise.ID, n.discovery.key, nil)
	if e != nil {
		return nil, e
	}
	tr, e := t.WithSessionOptions(noise.Prologue([]byte(n.relayEndID())))
	if e != nil {
		return nil, e
	}
	hello := tr.SecureOutbound
	if inbound {
		hello = tr.SecureInbound
	}
	c, e := hello(ctx, streamSocket{raw}, id)
	if e != nil {
		return nil, e
	}
	return &relayedStream{raw, c}, nil
}

func (n *Node) acceptRelayedFile(r *fileRelay, in network.Stream) {
	if r.ctx.Err() != nil || n.vault == nil {
		_ = in.Reset()
		return
	}
	defer in.Close()
	stop := context.AfterFunc(r.ctx, func() { _ = in.Reset() })
	defer stop()
	c, cancel := context.WithTimeout(r.ctx, 12*time.Second)
	defer cancel()
	end, _ := c.Deadline()
	var source relayTarget
	if in.SetDeadline(end) != nil || readFrame(in, &source) != nil || len(source.Peer) > 128 {
		return
	}
	id, e := peer.Decode(source.Peer)
	if e != nil || id == in.Conn().RemotePeer() || id == n.h.ID() {
		return
	}
	s, e := n.secureFileStream(c, in, id, true)
	if e != nil {
		return
	}
	var hello relayMessage
	if readFrame(s, &hello) != nil || hello.Ready || writeFrame(s, relayMessage{Ready: true}) != nil || hello.Probe {
		return
	}
	n.serveShard(s, true)
}

func (n *Node) openFileRelay(ctx context.Context, id peer.ID, probe bool) (network.Stream, error) {
	r := n.relayFiles.Load()
	if r == nil {
		return nil, errors.New("file relay disabled")
	}
	budget, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	stop := context.AfterFunc(r.ctx, cancel)
	defer stop()
	tries := 0
	for _, via := range n.h.Network().Peers() {
		if via == id || via == n.h.ID() {
			continue
		}
		if budget.Err() != nil || tries >= 8 {
			break
		}
		tries++
		s, e := n.tryFileRelay(budget, id, via, probe)
		if e == nil {
			return s, nil
		}
	}
	return nil, errors.New("no file relay path; enable Relay or Auto on three connected computers")
}
func (n *Node) tryFileRelay(ctx context.Context, id, via peer.ID, probe bool) (network.Stream, error) {
	raw, e := n.OpenStream(network.WithNoDial(ctx, "connected file relay"), via, n.relayHopID())
	if e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			_ = raw.Reset()
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = raw.Reset() })
	defer stop()
	end, _ := ctx.Deadline()
	if raw.SetDeadline(end) != nil || writeFrame(raw, relayTarget{id.String()}) != nil {
		return nil, errors.New("file relay unavailable")
	}
	s, e := n.secureFileStream(ctx, raw, id, false)
	if e != nil {
		return nil, e
	}
	var reply relayMessage
	if writeFrame(s, relayMessage{Probe: probe}) != nil || readFrame(s, &reply) != nil || !reply.Ready {
		return nil, errors.New("file relay not ready")
	}
	ok = true
	return s, nil
}
func (n *Node) ProbeFileRelay(ctx context.Context, raw string) error {
	id, e := peer.Decode(raw)
	if e != nil || id == n.h.ID() {
		return errors.New("invalid relay destination")
	}
	s, e := n.openFileRelay(ctx, id, true)
	if e != nil {
		return e
	}
	return s.Close()
}
