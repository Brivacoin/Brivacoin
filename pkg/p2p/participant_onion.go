package p2p

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
)

type onionRoute struct {
	address ma.Multiaddr
	until   time.Time
}

func walletLoopback(address ma.Multiaddr) (netip.AddrPort, bool) {
	if address == nil {
		return netip.AddrPort{}, false
	}
	kind, endpoint, err := manet.DialArgs(address)
	if err != nil || kind != "tcp4" {
		return netip.AddrPort{}, false
	}
	ap, err := netip.ParseAddrPort(endpoint)
	return ap, err == nil && ap.Addr() == netip.MustParseAddr("127.0.0.1") && ap.Port() != 0 &&
		address.String() == "/ip4/127.0.0.1/tcp/"+strconv.Itoa(int(ap.Port()))
}

func (r *relayPaths) isWalletIngress(c network.ConnMultiaddrs) bool {
	if !r.participant {
		return false
	}
	_, local := walletLoopback(c.LocalMultiaddr())
	_, remote := walletLoopback(c.RemoteMultiaddr())
	return local && remote
}

func (r *relayPaths) isWalletBridge(id peer.ID, addr ma.Multiaddr) bool {
	if !r.participant {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.walletBridges[id]
	return ok && time.Now().Before(entry.until) && entry.address.Equal(addr)
}

// ParticipantTarget is the private listener to which Tor forwards the wallet's
// own onion service. This endpoint never appears in network advertisements.
func (n *Node) ParticipantTarget() (string, error) {
	if n.relayPaths == nil || !n.relayPaths.participant {
		return "", errors.New("wallet meeting point is disabled")
	}
	for _, a := range n.h.Network().ListenAddresses() {
		if ap, ok := walletLoopback(a); ok {
			return ap.String(), nil
		}
	}
	return "", errors.New("wallet meeting point has no local listener")
}

// ConnectOnionBridge binds an authenticated contact identity to a running
// process-local onion tunnel. Both the transport handshake and signed discovery
// exchange still verify the peer. No socket address is accepted from the wire.
func (n *Node) ConnectOnionBridge(ctx context.Context, expectedPeerID, endpoint string) error {
	r := n.relayPaths
	id, err := peer.Decode(expectedPeerID)
	if r == nil || !r.participant || err != nil || id == n.h.ID() {
		return errors.New("invalid wallet meeting point peer")
	}
	ap, err := netip.ParseAddrPort(endpoint)
	if err != nil || ap.Addr() != netip.MustParseAddr("127.0.0.1") || ap.Port() == 0 {
		return errors.New("wallet meeting point requires a local onion bridge")
	}
	address, err := ma.NewMultiaddr("/ip4/127.0.0.1/tcp/" + strconv.Itoa(int(ap.Port())))
	if err != nil {
		return err
	}
	if _, reserved := r.direct[address.String()]; reserved {
		return errors.New("wallet meeting point overlaps a configured relay")
	}
	now := time.Now()
	r.mu.Lock()
	for other, route := range r.walletBridges {
		if !now.Before(route.until) {
			delete(r.walletBridges, other)
		}
	}
	if _, ok := r.walletBridges[id]; !ok && len(r.walletBridges) >= 32 {
		r.mu.Unlock()
		return errors.New("wallet meeting point cache is full")
	}
	r.walletBridges[id] = onionRoute{address: address, until: now.Add(10 * time.Minute)}
	r.mu.Unlock()
	if n.HasWalletOnionConnection(expectedPeerID) {
		return nil
	}
	return n.h.Connect(network.WithForceDirectDial(ctx, "authenticated wallet onion"), peer.AddrInfo{ID: id, Addrs: []ma.Multiaddr{address}})
}

func (n *Node) HasWalletOnionConnection(expectedPeerID string) bool {
	r := n.relayPaths
	id, err := peer.Decode(expectedPeerID)
	if r == nil || !r.participant || err != nil {
		return false
	}
	for _, conn := range n.h.Network().ConnsToPeer(id) {
		if conn.Stat().Direction == network.DirInbound && r.isWalletIngress(conn) ||
			conn.Stat().Direction == network.DirOutbound && r.isWalletBridge(id, conn.RemoteMultiaddr()) {
			return true
		}
	}
	return false
}

// ForgetOnionBridge revokes the permission and drops its local socket address
// from the peerstore before the bridge is released back to the OS.
func (n *Node) ForgetOnionBridge(expectedPeerID string) {
	id, err := peer.Decode(expectedPeerID)
	r := n.relayPaths
	if err != nil || r == nil {
		return
	}
	r.mu.Lock()
	entry, ok := r.walletBridges[id]
	delete(r.walletBridges, id)
	r.mu.Unlock()
	if ok {
		n.h.Peerstore().SetAddr(id, entry.address, 0)
	}
}

// Retain only an already-authenticated live outgoing connection. The contact
// loop invokes this only while the signed or pinned hostname is unchanged.
// Dropping a dead route frees a bridge slot for a newly joined participant.
func (n *Node) renewWalletBridge(raw string, now time.Time) bool {
	id, err := peer.Decode(raw)
	r := n.relayPaths
	if err != nil || r == nil || !r.participant {
		return false
	}
	connections := n.h.Network().ConnsToPeer(id)
	r.mu.Lock()
	defer r.mu.Unlock()
	route, ok := r.walletBridges[id]
	if !ok || !now.Before(route.until) {
		return false
	}
	for _, c := range connections {
		if c.Stat().Direction == network.DirOutbound && route.address.Equal(c.RemoteMultiaddr()) {
			if expiry := now.Add(10 * time.Minute); route.until.Before(expiry) {
				route.until = expiry
				r.walletBridges[id] = route
			}
			return true
		}
	}
	return false
}
