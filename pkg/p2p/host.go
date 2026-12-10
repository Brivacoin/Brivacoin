package p2p

// This small adapter deliberately avoids importing libp2p's root package, whose
// default-constructor table retains WebRTC/WebTransport implementations even
// when NoTransports is selected. All required services remain enabled below.
// config.Config is an upstream non-stable API: its version is pinned in go.mod,
// and every upgrade must rerun TCP, discovery, proof and replica integration tests.

import (
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"

	libconfig "github.com/libp2p/go-libp2p/config"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/transport"
	"github.com/libp2p/go-libp2p/p2p/host/autorelay"
	basichost "github.com/libp2p/go-libp2p/p2p/host/basic"
	"github.com/libp2p/go-libp2p/p2p/host/peerstore/pstoremem"
	rcmgr "github.com/libp2p/go-libp2p/p2p/host/resource-manager"
	"github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/net/connmgr"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	"github.com/libp2p/go-libp2p/p2p/net/upgrader"
	"github.com/libp2p/go-libp2p/p2p/security/noise"
	libtls "github.com/libp2p/go-libp2p/p2p/security/tls"
	"github.com/libp2p/go-libp2p/p2p/transport/tcp"
	"github.com/libp2p/go-libp2p/p2p/transport/tcpreuse"
	ma "github.com/multiformats/go-multiaddr"
	"go.uber.org/fx"
)

func newTCPHost(cfg Config, key libcrypto.PrivKey, routes *relayPaths, traffic *nodeTraffic) (host.Host, error) {
	var listen []ma.Multiaddr
	for _, raw := range cfg.Listen {
		a, err := ma.NewMultiaddr(raw)
		if err != nil {
			return nil, err
		}
		listen = append(listen, a)
	}
	var relays []peer.AddrInfo
	for _, raw := range cfg.Relays {
		a, err := parseAddress(raw, cfg.AllowPrivate)
		if err != nil {
			return nil, err
		}
		relays = append(relays, *a)
	}
	tcpConstructor := func(u transport.Upgrader, rm network.ResourceManager, shared *tcpreuse.ConnMgr) (*tcp.TcpTransport, error) {
		return tcp.NewTCPTransport(u, rm, shared)
	}
	ps, err := pstoremem.NewPeerstore()
	if err != nil {
		return nil, err
	}
	cm, err := connmgr.NewConnManager(32, 64, connmgr.WithGracePeriod(30*time.Second))
	if err != nil {
		_ = ps.Close()
		return nil, err
	}
	// Concrete bounded limits remain active independently of application stream
	// limits. They also cover discovery, identify, NAT and relay protocols.
	limits := rcmgr.PartialLimitConfig{
		System:              rcmgr.ResourceLimits{Conns: 128, Streams: 512, Memory: 512 << 20, FD: 256},
		ServiceDefault:      rcmgr.ResourceLimits{Streams: 128, Memory: 64 << 20},
		ServicePeerDefault:  rcmgr.ResourceLimits{Streams: 16, Memory: 16 << 20},
		ProtocolDefault:     rcmgr.ResourceLimits{Streams: 128, Memory: 64 << 20},
		ProtocolPeerDefault: rcmgr.ResourceLimits{Streams: 16, Memory: 32 << 20},
		PeerDefault:         rcmgr.ResourceLimits{Conns: 8, Streams: 64, Memory: 384 << 20},
		Stream:              rcmgr.ResourceLimits{Memory: 352 << 20},
		Protocol:            map[protocol.ID]rcmgr.ResourceLimits{protocol.ID("/ibr/" + cfg.GenesisHash + "/parcel/1"): {Streams: 4, Memory: 352 << 20}, protocol.ID("/ibr/" + cfg.GenesisHash + "/mailbox/1"): {Streams: 4, Memory: 352 << 20}},
		ProtocolPeer:        map[protocol.ID]rcmgr.ResourceLimits{protocol.ID("/ibr/" + cfg.GenesisHash + "/parcel/1"): {Streams: 2, Memory: 352 << 20}, protocol.ID("/ibr/" + cfg.GenesisHash + "/mailbox/1"): {Streams: 2, Memory: 352 << 20}},
	}.Build(rcmgr.DefaultLimits.AutoScale())
	rm, err := rcmgr.NewResourceManager(rcmgr.NewFixedLimiter(limits), rcmgr.WithMetricsDisabled())
	if err != nil {
		_ = cm.Close()
		_ = ps.Close()
		return nil, err
	}
	c := libconfig.Config{
		Reporter: traffic, PeerKey: key, Peerstore: ps, ListenAddrs: listen,
		Muxers:             []upgrader.StreamMuxer{{ID: yamux.ID, Muxer: yamux.DefaultTransport}},
		SecurityTransports: []libconfig.Security{{ID: noise.ID, Constructor: noise.New}, {ID: libtls.ID, Constructor: libtls.New}},
		Transports:         []fx.Option{fx.Provide(fx.Annotate(tcpConstructor, fx.As(new(transport.Transport)), fx.ResultTags(`group:"transport"`)))},
		ConnManager:        cm, ResourceManager: rm, ConnectionGater: addressGate{allowPrivate: cfg.AllowPrivate, lanOnly: cfg.LANOnly},
		Relay: true, RelayCustom: true, EnableHolePunching: true, NATManager: basichost.NewNATManager,
		AutoNATConfig: libconfig.AutoNATConfig{EnableService: true, ThrottleGlobalLimit: 30, ThrottlePeerLimit: 3, ThrottleInterval: time.Minute},
		UserAgent:     "Brivacoin-Vault/1.0.0", DisableMetrics: true,
		IPv6BlackHoleSuccessCounter: &swarm.BlackHoleSuccessCounter{N: 100, MinSuccesses: 5, Name: "IPv6"},
	}
	if cfg.LANOnly {
		// Local cross-device testing must not automatically map router ports
		// or request Internet relays. The pinned authority is on the LAN.
		c.NATManager = nil
		c.EnableHolePunching = false
		c.Relay = false
		c.AutoNATConfig.EnableService = false
	}
	if routes != nil {
		// No direct IP address enters Identify. The circuit
		// transport accepts inbound streams on existing outbound reservations.
		c.ListenAddrs = nil
		if cfg.ParticipantOnion {
			// A loopback destination is a Tor SOCKS tunnel to another computer.
			// The swarm's five-second local deadline cuts off valid cold circuits.
			c.DialTimeout = 25 * time.Second
			c.SwarmOpts = append(c.SwarmOpts, swarm.WithDialTimeoutLocal(c.DialTimeout))
			// The wallet's Tor service forwards here. Identify and signed
			// advertisements still expose only the dedicated route factory.
			local, err := ma.NewMultiaddr("/ip4/127.0.0.1/tcp/0")
			if err != nil {
				return nil, err
			}
			c.ListenAddrs = []ma.Multiaddr{local}
		}
		c.NATManager = nil
		c.EnableHolePunching = false
		c.AutoNATConfig.EnableService = false
		private := network.ReachabilityPrivate
		c.AutoNATConfig.ForceReachability = &private
		c.DisableIdentifyAddressDiscovery = true
		c.AddrsFactory = routes.addresses
		c.ConnectionGater = routes
	}
	if len(relays) > 0 && !cfg.LANOnly && routes == nil {
		c.EnableAutoRelay = true
		c.AutoRelayOpts = []autorelay.Option{autorelay.WithStaticRelays(relays)}
	}
	h, err := c.NewNode()
	if err != nil {
		_ = rm.Close()
		_ = cm.Close()
		_ = ps.Close()
		return nil, err
	}
	return h, nil
}
