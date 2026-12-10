package p2p

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	circuit "github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	ma "github.com/multiformats/go-multiaddr"
)

// Direct connections may go only to pinned endpoints. Every other
// peer must use a circuit through a pinned relay, even if a signed advertisement
// or an Identify message supplies a usable direct address.
type relayPaths struct {
	participant   bool
	walletBridges map[peer.ID]onionRoute
	direct        map[string]map[peer.ID]bool
	circuits      map[string]peer.ID
	relays        map[peer.ID]*peer.AddrInfo
	mu            sync.RWMutex
	reserved      map[peer.ID]time.Time
	connections   map[peer.ID]string
}

func newRelayPaths(cfg Config) (*relayPaths, error) {
	if !cfg.RelayOnly {
		return nil, nil
	}
	if (len(cfg.Relays) == 0 && (!cfg.ParticipantOnion || !cfg.AllowPrivate || len(cfg.Bootstrap) != 0 || cfg.ContactBook == nil)) || cfg.LANOnly {
		return nil, errors.New("relay-only mode requires configured relays and no direct announcement")
	}
	r := &relayPaths{participant: cfg.ParticipantOnion, walletBridges: make(map[peer.ID]onionRoute), relays: make(map[peer.ID]*peer.AddrInfo), direct: make(map[string]map[peer.ID]bool), circuits: make(map[string]peer.ID), reserved: make(map[peer.ID]time.Time), connections: make(map[peer.ID]string)}
	for i, endpoints := range [][]string{cfg.Bootstrap, cfg.Relays} {
		for _, endpoint := range endpoints {
			info, err := parseAddress(endpoint, cfg.AllowPrivate)
			if err != nil {
				return nil, err
			}
			for _, a := range info.Addrs {
				if len(a.Protocols()) != 2 {
					return nil, errors.New("relay endpoints must be direct IP/TCP addresses")
				}
				if r.direct[a.String()] == nil {
					r.direct[a.String()] = make(map[peer.ID]bool)
				}
				r.direct[a.String()][info.ID] = true
			}
			if i == 1 {
				if existing := r.relays[info.ID]; existing != nil {
					existing.Addrs = append(existing.Addrs, info.Addrs...)
				} else {
					r.relays[info.ID] = info
				}
				r.circuits[endpoint+"/p2p-circuit"] = info.ID
			}
		}
	}
	return r, nil
}

func (r *relayPaths) addresses([]ma.Multiaddr) []ma.Multiaddr {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []ma.Multiaddr
	for raw, id := range r.circuits {
		if time.Now().Before(r.reserved[id]) {
			address, err := ma.NewMultiaddr(raw)
			if err == nil {
				out = append(out, address)
			}
		}
	}
	return out
}

func (r *relayPaths) isCircuit(a ma.Multiaddr) bool {
	raw := a.String()
	base, extra, ok := strings.Cut(raw, "/p2p-circuit")
	if !ok {
		return false
	}
	if _, ok := r.circuits[base+"/p2p-circuit"]; !ok {
		return false
	}
	if extra == "" {
		return true
	}
	if !strings.HasPrefix(extra, "/p2p/") {
		return false
	}
	_, err := peer.Decode(strings.TrimPrefix(extra, "/p2p/"))
	return err == nil
}

func (r *relayPaths) InterceptPeerDial(peer.ID) bool { return true }
func (r *relayPaths) isAdvertisedRoute(id peer.ID, a ma.Multiaddr) bool {
	return r.direct[a.String()][id] || r.isCircuit(a)
}
func (r *relayPaths) InterceptAddrDial(id peer.ID, a ma.Multiaddr) bool {
	return r.isAdvertisedRoute(id, a) || r.isWalletBridge(id, a)
}
func (r *relayPaths) InterceptAccept(c network.ConnMultiaddrs) bool {
	return r.isCircuit(c.RemoteMultiaddr()) || r.isWalletIngress(c)
}
func (r *relayPaths) InterceptSecured(d network.Direction, id peer.ID, c network.ConnMultiaddrs) bool {
	if r.isCircuit(c.RemoteMultiaddr()) {
		return true
	}
	if d == network.DirInbound {
		return r.isWalletIngress(c)
	}
	return r.direct[c.RemoteMultiaddr().String()][id] || r.isWalletBridge(id, c.RemoteMultiaddr())
}
func (r *relayPaths) InterceptUpgraded(c network.Conn) (bool, control.DisconnectReason) {
	return r.InterceptSecured(c.Stat().Direction, c.RemotePeer(), c), 0
}

func (n *Node) maintainReservation(info peer.AddrInfo) {
	defer n.wg.Done()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		if n.ctx.Err() != nil {
			return
		}
		n.renewReservation(info)
		select {
		case <-n.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (n *Node) renewReservation(info peer.AddrInfo) {
	r := n.relayPaths
	r.mu.RLock()
	expiry, prior := r.reserved[info.ID], r.connections[info.ID]
	r.mu.RUnlock()
	for _, conn := range n.h.Network().ConnsToPeer(info.ID) {
		if conn.ID() == prior && time.Until(expiry) > 5*time.Minute {
			return
		}
	}
	ctx, stop := context.WithTimeout(n.ctx, 30*time.Second)
	defer stop()
	res, err := circuit.Reserve(ctx, n.h, info)
	current := n.h.Network().ConnsToPeer(info.ID)
	r.mu.Lock()
	if err != nil || len(current) == 0 {
		delete(r.reserved, info.ID)
		delete(r.connections, info.ID)
		r.mu.Unlock()
		return
	}
	r.reserved[info.ID] = res.Expiration
	r.connections[info.ID] = current[0].ID()
	r.mu.Unlock()
	n.h.ConnManager().Protect(info.ID, "ibr-relay")
}
