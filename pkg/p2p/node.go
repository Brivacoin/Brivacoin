// Package p2p implements authenticated IBR v0.2 shard transfer and signed,
// bounded peer-exchange discovery. Peer advertisements are hints, never proof
// of storage or independent ownership. Joining an existing network requires
// at least one configured bootstrap address and a pinned genesis hash.
package p2p

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"brivacoin.local/ibr/internal/meshcontact"
	"brivacoin.local/ibr/internal/peercontact"
	"github.com/libp2p/go-libp2p/core/control"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"

	"brivacoin.local/ibr/pkg/storage"
)

const (
	defaultNetwork = "devnet-v2"
	streamTimeout  = 20 * time.Second
	maxCandidates  = 128
)

var networkName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// Config contains no embedded bootstrap identities or private keys. Identity is
// an optional 32-byte Ed25519 seed; applications should derive and persist it.
// Network is a lowercase scope name of at most 64 bytes, matching ledger IDs.
// AllowPrivate permits private/loopback addresses for LAN and integration tests.
// Writes fail closed unless the authenticated client's peer ID is allowlisted.
type Config struct {
	OnionSeeds       []meshcontact.Seed
	ContactBook      *peercontact.Book // enabled only for wallet-onion networks and their rendezvous nodes
	Listen           []string
	Bootstrap        []string
	Relays           []string
	Vault            *storage.Vault
	Identity         []byte
	Network          string
	GenesisHash      string
	AllowPrivate     bool
	WriteAllowlist   []string
	RetryBootstrap   bool   // fixed LAN clients may start offline and redial known seeds
	RelayOnly        bool   // communicate with other participants through reserved relay circuits
	CachePath        string // optional private file for previously authenticated circuit-only routes
	ParticipantOnion bool   // listen on an unadvertised loopback socket for the wallet's own onion
	LANOnly          bool   // restrict addresses to local IPv4 and disable NAT/relay services
}

// Replica names an acknowledged encrypted-shard holder. Addresses include the
// /p2p/<peer ID> suffix and are persisted inside the owner's encrypted manifest.
type Replica struct {
	PeerID    string   `json:"peer_id"`
	Addresses []string `json:"addresses"`
}

type Node struct {
	priority         atomic.Pointer[Priority]
	relayFiles       atomic.Pointer[fileRelay]
	relayMu          sync.Mutex
	traffic          *nodeTraffic
	walletContacts   walletContactExchange
	h                host.Host
	discovery        *peerExchange
	relayPaths       *relayPaths
	cachePath        string
	vault            *storage.Vault
	protocol         protocol.ID
	networkName      string
	genesisHash      string
	allowPrivate     bool
	ctx              context.Context
	cancel           context.CancelFunc
	wg               sync.WaitGroup
	mu               sync.Mutex
	allowed          map[peer.ID]bool
	shardLocks       [4096]sync.Mutex
	uploadAuthorizer func(context.Context, string, string, string, uint32) error
	inflight         map[peer.ID]int
	payloads         map[peer.ID]int
	outbound         map[peer.ID]*outboundGate
	closing          bool
	semaphore        chan struct{}
	closeOnce        sync.Once
	closeErr         error
}

// New opens a TCP libp2p host using Noise or TLS, AutoNAT, relay support and
// DCUtR hole punching. NAT traversal is best effort: difficult NATs require a
// reachable configured relay, and relays must support the needed transfer size.
func New(ctx context.Context, cfg Config) (*Node, error) {
	if ctx == nil {
		return nil, errors.New("nil context")
	}
	if cfg.Network == "" {
		cfg.Network = defaultNetwork
	}
	if !networkName.MatchString(cfg.Network) {
		return nil, errors.New("invalid network name")
	}
	if cfg.GenesisHash == "" {
		if !cfg.AllowPrivate {
			return nil, errors.New("public networking requires a pinned genesis hash")
		}
		// Compatibility for isolated LAN tests without a ledger. Applications
		// with a ledger must explicitly bind its actual genesis configuration.
		cfg.GenesisHash = hashData([]byte("IBR/isolated-test/v0.2/" + cfg.Network))
	}
	if !validHash(cfg.GenesisHash) {
		return nil, errors.New("genesis hash must be canonical SHA-256 hex")
	}
	if len(cfg.Listen) > 16 || len(cfg.Bootstrap) > 32 || len(cfg.Relays) > 16 {
		return nil, errors.New("too many configured addresses")
	}
	if len(cfg.Listen) == 0 {
		cfg.Listen = []string{fmt.Sprintf("/ip4/%s/tcp/0", net.IPv4zero.String())}
	}
	for _, a := range cfg.Listen {
		if len(a) > 512 {
			return nil, errors.New("listen address too long")
		}
		if _, err := ma.NewMultiaddr(a); err != nil {
			return nil, fmt.Errorf("listen address: %w", err)
		}
	}
	var key libcrypto.PrivKey
	var err error
	if len(cfg.Identity) == 0 {
		key, _, err = libcrypto.GenerateEd25519Key(rand.Reader)
	} else {
		if len(cfg.Identity) != ed25519.SeedSize {
			return nil, errors.New("identity must be a 32-byte Ed25519 seed")
		}
		private := ed25519.NewKeyFromSeed(cfg.Identity)
		key, err = libcrypto.UnmarshalEd25519PrivateKey(private)
		// libp2p retains this slice; it must live as long as the host identity.
	}
	if err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	routes, err := newRelayPaths(cfg)
	if err != nil {
		return nil, err
	}
	traffic := &nodeTraffic{}
	h, err := newTCPHost(cfg, key, routes, traffic)
	if err != nil {
		return nil, fmt.Errorf("libp2p: %w", err)
	}
	nctx, cancel := context.WithCancel(ctx)
	n := &Node{h: h, traffic: traffic, vault: cfg.Vault, relayPaths: routes, cachePath: cfg.CachePath,
		protocol:    protocol.ID("/ibr/v0.2/" + cfg.Network + "/" + cfg.GenesisHash + "/shards"),
		networkName: cfg.Network, genesisHash: cfg.GenesisHash, allowPrivate: cfg.AllowPrivate,
		ctx: nctx, cancel: cancel, allowed: make(map[peer.ID]bool), inflight: make(map[peer.ID]int), outbound: make(map[peer.ID]*outboundGate), semaphore: make(chan struct{}, 2*ParallelShardStreams+4)}
	n.discovery = newPeerExchange(n, key)
	n.walletContacts.book = cfg.ContactBook
	n.walletContacts.seeds = append([]meshcontact.Seed(nil), cfg.OnionSeeds...)
	if err = n.SetWriteAllowlist(cfg.WriteAllowlist); err != nil {
		cancel()
		_ = h.Close()
		return nil, err
	}
	h.SetStreamHandler(n.protocol, n.handleStream)
	h.SetStreamHandler(n.discovery.protocol, n.discovery.handle)
	if cfg.ContactBook != nil {
		h.SetStreamHandler(n.discovery.walletProtocol(), n.discovery.handle)
	}
	for _, addr := range cfg.Bootstrap {
		if _, err = parseAddress(addr, cfg.AllowPrivate); err != nil {
			_ = n.Close()
			return nil, fmt.Errorf("bootstrap: %w", err)
		}
		if cfg.RetryBootstrap {
			continue
		}
		cctx, stop := context.WithTimeout(ctx, streamTimeout)
		err = n.Connect(cctx, addr)
		stop()
		if err != nil {
			_ = n.Close()
			return nil, fmt.Errorf("bootstrap: %w", err)
		}
	}
	if routes != nil {
		for _, relay := range routes.relays {
			n.wg.Add(1)
			go n.maintainReservation(*relay)
		}
		if n.cachePath != "" {
			n.wg.Add(1)
			go n.restoreRoutes()
		}
	}
	n.wg.Add(1)
	go n.advertiseLoop()
	if cfg.RetryBootstrap && len(cfg.Bootstrap) > 0 {
		n.wg.Add(1)
		go n.bootstrapLoop(append([]string(nil), cfg.Bootstrap...))
	}
	return n, nil
}

// bootstrapLoop retries pinned seed addresses after startup or disconnection.
// A failed dial never creates a new genesis. Noise/TLS and the scoped exchange
// authenticate the destination before it is used as a discovery hint.
func (n *Node) bootstrapLoop(addresses []string) {
	defer n.wg.Done()
	for {
		for _, address := range addresses {
			if n.ctx.Err() != nil {
				return
			}
			ctx, cancel := context.WithTimeout(n.ctx, 15*time.Second)
			// Contact all configured seeds so two independent bootstrap groups
			// can exchange provider hints and survive one seed's departure.
			_ = n.Connect(ctx, address)
			cancel()
		}
		timer := time.NewTimer(20 * time.Second)
		select {
		case <-n.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (n *Node) ID() string      { return n.h.ID().String() }
func (n *Node) Host() host.Host { return n.h }
func (n *Node) Peers() int      { return len(n.h.Network().Peers()) }

// OpenStream permits circuit-v2 connections for the app protocols. libp2p
// otherwise rejects streams on a relay even after a valid reservation.
func (n *Node) OpenStream(ctx context.Context, id peer.ID, p ...protocol.ID) (network.Stream, error) {
	return n.h.NewStream(network.WithAllowLimitedConn(ctx, "Brivacoin authenticated application stream"), id, p...)
}

func (n *Node) ShardTimeout() time.Duration {
	if n.relayPaths != nil {
		return 3 * time.Minute
	}
	return streamTimeout
}

func (n *Node) connected(id peer.ID) bool {
	return len(n.h.Network().ConnsToPeer(id)) != 0
}

func (n *Node) Addresses() []string {
	return n.replica(n.h.ID()).Addresses
}

func (n *Node) replica(id peer.ID) Replica {
	addrs := n.h.Peerstore().Addrs(id)
	if id == n.h.ID() {
		addrs = n.h.Addrs()
		if n.relayPaths != nil {
			addrs = n.relayPaths.addresses(nil)
		}
	}
	result := Replica{PeerID: id.String(), Addresses: make([]string, 0, len(addrs))}
	for _, a := range addrs {
		if n.relayPaths != nil && !n.relayPaths.isCircuit(a) {
			continue
		}
		if !n.allowPrivate && !manet.IsPublicAddr(a) {
			continue
		}
		result.Addresses = append(result.Addresses, a.String()+"/p2p/"+id.String())
		if len(result.Addresses) == 8 {
			break
		}
	}
	sort.Strings(result.Addresses)
	return result
}

// SetWriteAllowlist atomically replaces the upload policy. Empty means deny all;
// a wildcard is deliberately unsupported. It does not grant remote delete access.
func (n *Node) SetWriteAllowlist(ids []string) error {
	if len(ids) > 4096 {
		return errors.New("upload allowlist too large")
	}
	allowed := make(map[peer.ID]bool, len(ids))
	for _, raw := range ids {
		id, err := peer.Decode(raw)
		if err != nil {
			return errors.New("invalid allowlisted peer ID")
		}
		allowed[id] = true
	}
	n.mu.Lock()
	n.allowed = allowed
	n.mu.Unlock()
	return nil
}

func ValidateEndpoint(raw string, allowPrivate bool) error {
	_, err := parseAddress(raw, allowPrivate)
	return err
}

func parseAddress(raw string, allowPrivate bool) (*peer.AddrInfo, error) {
	if len(raw) > 1024 {
		return nil, errors.New("peer address too long")
	}
	a, err := ma.NewMultiaddr(raw)
	if err != nil {
		return nil, errors.New("invalid peer multiaddress")
	}
	info, err := peer.AddrInfoFromP2pAddr(a)
	if err != nil {
		return nil, errors.New("peer address requires /p2p identity")
	}
	if !allowPrivate {
		for _, address := range info.Addrs {
			if !manet.IsPublicAddr(address) {
				return nil, errors.New("private peer address requires AllowPrivate")
			}
		}
	}
	return info, nil
}

func (n *Node) Connect(ctx context.Context, address string) error {
	info, err := parseAddress(address, n.allowPrivate)
	if err != nil {
		return err
	}
	if info.ID == n.h.ID() {
		return nil
	}
	wasConnected := n.connected(info.ID)
	if err := n.h.Connect(network.WithAllowLimitedConn(ctx, "Brivacoin circuit"), *info); err != nil {
		return err
	}
	if err := n.discovery.exchange(ctx, info.ID, true); err != nil {
		if !wasConnected {
			_ = n.h.Network().ClosePeer(info.ID)
		}
		return fmt.Errorf("authenticated peer exchange: %w", err)
	}
	return nil
}

// Remember validates persisted hints before adding them to libp2p's peerstore.
// Successful Noise/TLS handshakes still have to authenticate each advertised ID.
func (n *Node) Remember(replicas []Replica) error {
	if len(replicas) > maxCandidates {
		return errors.New("too many replica hints")
	}
	for _, r := range replicas {
		id, err := peer.Decode(r.PeerID)
		if err != nil {
			return errors.New("invalid replica peer ID")
		}
		if len(r.Addresses) > 16 {
			return errors.New("too many replica addresses")
		}
		var addrs []ma.Multiaddr
		for _, raw := range r.Addresses {
			info, e := parseAddress(raw, n.allowPrivate)
			if e != nil {
				return e
			}
			if info.ID != id {
				return errors.New("replica address identity mismatch")
			}
			addrs = append(addrs, info.Addrs...)
		}
		n.h.Peerstore().AddAddrs(id, addrs, 24*time.Hour)
	}
	return nil
}

// Close stops stream handlers before returning. The caller owns the vault and
// may close it after Close has completed. Close is idempotent.
func (n *Node) Close() error {
	n.closeOnce.Do(func() {
		n.mu.Lock()
		n.closing = true
		n.mu.Unlock()
		n.cancel()
		n.SetRelayFiles(false)
		n.h.RemoveStreamHandler(n.protocol)
		n.h.RemoveStreamHandler(n.discovery.protocol)
		if n.walletContacts.book != nil {
			n.h.RemoveStreamHandler(n.discovery.walletProtocol())
		}
		n.closeErr = n.h.Close()
		n.wg.Wait()
	})
	return n.closeErr
}

// addressGate also checks the resolved connection address, preventing a public
// DNS hint from quietly dialing a private service when AllowPrivate is false.
type addressGate struct{ allowPrivate, lanOnly bool }

func (g addressGate) permits(a ma.Multiaddr) bool {
	if g.lanOnly {
		raw, err := a.ValueForProtocol(ma.P_IP4)
		if err != nil {
			return false
		}
		ip, err := netip.ParseAddr(raw)
		return err == nil && ip.Is4() && (ip.IsPrivate() || ip.IsLoopback())
	}
	return g.allowPrivate || manet.IsPublicAddr(a)
}

func (g addressGate) InterceptPeerDial(peer.ID) bool { return true }
func (g addressGate) InterceptAddrDial(_ peer.ID, a ma.Multiaddr) bool {
	return g.permits(a)
}
func (g addressGate) InterceptAccept(c network.ConnMultiaddrs) bool {
	return g.permits(c.RemoteMultiaddr())
}
func (g addressGate) InterceptSecured(_ network.Direction, _ peer.ID, c network.ConnMultiaddrs) bool {
	return g.permits(c.RemoteMultiaddr())
}
func (g addressGate) InterceptUpgraded(c network.Conn) (bool, control.DisconnectReason) {
	return g.permits(c.RemoteMultiaddr()), 0
}
