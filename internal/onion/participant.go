package onion

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"sync"

	"github.com/libp2p/go-libp2p/core/peer"
	"golang.org/x/net/proxy"
)

// Participant owns one stable v3 service reachable only via Tor and a bounded
// set of local TCP bridges. Callers pin the remote libp2p identity corresponding
// to each bridge before dialing it. Remote contacts cannot choose a port or IP.
type Participant struct {
	Hostname string
	ctx      context.Context
	cancel   context.CancelFunc
	process  *process
	tunnel   proxy.ContextDialer
	mu       sync.Mutex
	bridges  map[string]contactBridge
}

type contactBridge struct {
	hostname string
	listener net.Listener
	cancel   context.CancelFunc
}

const maxParticipantBridges = 32

func StartParticipant(ctx context.Context, dir, target string) (*Participant, error) {
	if !loopbackEndpoint(target) || target == RelayAddress || target == BridgeAddress {
		return nil, errors.New("participant service requires an independent IPv4 loopback listener")
	}
	run, cancel := context.WithCancel(ctx)
	proc, hostname, err := startTorProcess(run, filepath.Join(dir, "tor-participant"), target, false)
	if err != nil {
		cancel()
		return nil, err
	}
	dialer, err := onionDialer(proc.socks)
	if err != nil {
		cancel()
		proc.Close()
		return nil, err
	}
	p := &Participant{Hostname: hostname, ctx: run, cancel: cancel, process: proc, tunnel: dialer, bridges: make(map[string]contactBridge)}
	go func() {
		select {
		case <-run.Done():
		case <-proc.done:
		}
		p.Close()
	}()
	return p, nil
}

// Done closes if the private Tor process exits or the wallet shuts down.
func (p *Participant) Done() <-chan struct{} { return p.ctx.Done() }

func (p *Participant) Close() {
	p.cancel()
	p.mu.Lock()
	for id, b := range p.bridges {
		b.cancel()
		_ = b.listener.Close()
		delete(p.bridges, id)
	}
	p.mu.Unlock()
	p.process.Close()
}

// Bridge allocates at most one live entry per known identity. When an identity
// publishes a newer verified hostname, its old ingress and circuits are closed.
func (p *Participant) Bridge(peerID, hostname string) (string, error) {
	id, err := peer.Decode(peerID)
	if err != nil || id.String() != peerID || !ValidHost(hostname) || hostname == p.Hostname {
		return "", errors.New("invalid Tor peer contact")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.ctx.Err(); err != nil {
		return "", err
	}
	existing, mapped := p.bridges[peerID]
	if mapped && existing.hostname == hostname {
		return existing.listener.Addr().String(), nil
	}
	if !mapped && len(p.bridges) >= maxParticipantBridges {
		return "", errors.New("participant bridge limit reached")
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	if mapped {
		existing.cancel()
		_ = existing.listener.Close()
	}
	ctx, cancel := context.WithCancel(p.ctx)
	p.bridges[peerID] = contactBridge{hostname: hostname, listener: l, cancel: cancel}
	go serveBridge(ctx, l, p.tunnel, hostname)
	return l.Addr().String(), nil
}

// Forget removes a bridge after the corresponding signed route expires or is
// evicted. It also cancels active forwarding to the former endpoint.
func (p *Participant) Forget(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if b, ok := p.bridges[id]; ok {
		b.cancel()
		_ = b.listener.Close()
		delete(p.bridges, id)
	}
}

// DialMonitor keeps the optional metrics connection separate from the wallet's
// contact book and transfer bridges. Only v3 service destinations are accepted.
func (p *Participant) DialMonitor(ctx context.Context, hostname string) (net.Conn, error) {
	if p == nil || p.tunnel == nil || !ValidHost(hostname) || hostname == p.Hostname {
		return nil, errors.New("invalid monitor destination")
	}
	return p.tunnel.DialContext(ctx, "tcp", net.JoinHostPort(hostname, ServicePort))
}
