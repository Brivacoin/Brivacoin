package p2p

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"sort"
	"testing"
	"time"

	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

func fixtureAdvertisement(t *testing.T, n *Node, at time.Time, ip net.IP) (advertisement, libcrypto.PrivKey) {
	t.Helper()
	key, pub, err := libcrypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := pub.Raw()
	if err != nil {
		t.Fatal(err)
	}
	a := advertisement{Version: wireVersion, Network: n.networkName, GenesisHash: n.genesisHash, PeerID: id.String(), PublicKey: raw,
		Sequence: uint64(at.UnixNano()), IssuedAt: at.Unix(), ExpiresAt: at.Unix() + int64(advertisementTTL/time.Second), Storage: true,
		Addresses: []string{fmt.Sprintf("/ip4/%s/tcp/4242/p2p/%s", ip.String(), id)}}
	resignAdvertisement(t, &a, key)
	return a, key
}

func resignAdvertisement(t *testing.T, a *advertisement, key libcrypto.PrivKey) {
	t.Helper()
	var err error
	a.Signature, err = key.Sign(a.signingBytes())
	if err != nil {
		t.Fatal(err)
	}
}

func TestSignedAdvertisementIdentityScopeAndLifetime(t *testing.T) {
	n, _ := localNode(t, false, nil)
	now := time.Now()
	original, key := fixtureAdvertisement(t, n, now, net.IPv4(127, 0, 0, 1))
	if _, err := validateAdvertisement(original, n.networkName, n.genesisHash, true, now); err != nil {
		t.Fatal(err)
	}
	other, otherKey := fixtureAdvertisement(t, n, now, net.IPv4(127, 0, 0, 1))
	cases := []struct {
		name   string
		change func(*advertisement)
	}{
		{"forged_signature", func(a *advertisement) { a.Signature[0] ^= 1 }},
		{"foreign_signing_key", func(a *advertisement) { resignAdvertisement(t, a, otherKey) }},
		{"key_identity_mismatch", func(a *advertisement) { a.PeerID = other.PeerID; resignAdvertisement(t, a, key) }},
		{"wrong_network", func(a *advertisement) { a.Network = "foreign-network"; resignAdvertisement(t, a, key) }},
		{"wrong_genesis", func(a *advertisement) {
			a.GenesisHash = hashData([]byte("foreign genesis"))
			resignAdvertisement(t, a, key)
		}},
		{"old_protocol", func(a *advertisement) { a.Version = 1; resignAdvertisement(t, a, key) }},
		{"expired", func(a *advertisement) {
			at := now.Add(-advertisementTTL - time.Second)
			a.Sequence = uint64(at.UnixNano())
			a.IssuedAt = at.Unix()
			a.ExpiresAt = a.IssuedAt + int64(advertisementTTL/time.Second)
			resignAdvertisement(t, a, key)
		}},
		{"future_clock", func(a *advertisement) {
			at := now.Add(2 * time.Minute)
			a.Sequence = uint64(at.UnixNano())
			a.IssuedAt = at.Unix()
			a.ExpiresAt = a.IssuedAt + int64(advertisementTTL/time.Second)
			resignAdvertisement(t, a, key)
		}},
		{"extended_lifetime", func(a *advertisement) { a.ExpiresAt++; resignAdvertisement(t, a, key) }},
		{"inconsistent_sequence", func(a *advertisement) { a.Sequence += 1_000_000_000; resignAdvertisement(t, a, key) }},
		{"duplicate_address", func(a *advertisement) {
			a.Addresses = append(a.Addresses, a.Addresses[0])
			resignAdvertisement(t, a, key)
		}},
		{"oversized_address_list", func(a *advertisement) {
			a.Addresses = []string{a.Addresses[0], a.Addresses[0], a.Addresses[0]}
			resignAdvertisement(t, a, key)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := cloneAdvertisement(original)
			tc.change(&a)
			if _, err := validateAdvertisement(a, n.networkName, n.genesisHash, true, now); err == nil {
				t.Fatal("invalid signed advertisement accepted")
			}
		})
	}
	// Preserve the exact distinction between an empty address array and null
	// when forwarding an otherwise valid signed record for a connected client.
	a := cloneAdvertisement(original)
	a.Addresses = []string{}
	resignAdvertisement(t, &a, key)
	copied := cloneAdvertisement(a)
	if _, err := validateAdvertisement(copied, n.networkName, n.genesisHash, true, now); err != nil {
		t.Fatal(err)
	}
}

func TestAdvertisementReplayDoesNotRefreshOrReplace(t *testing.T) {
	n, _ := localNode(t, false, nil)
	now := time.Now()
	a, key := fixtureAdvertisement(t, n, now, net.IPv4(127, 0, 0, 1))
	if err := n.discovery.accept([]advertisement{a}, now); err != nil {
		t.Fatal(err)
	}
	id, _ := peer.Decode(a.PeerID)
	if err := n.discovery.accept([]advertisement{a}, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	cached := n.discovery.records[id].ad
	if cached.ExpiresAt != a.ExpiresAt || cached.Sequence != a.Sequence {
		t.Fatal("duplicate extended record lifetime")
	}
	older := cloneAdvertisement(a)
	older.Sequence--
	older.IssuedAt = int64(older.Sequence / 1_000_000_000)
	older.ExpiresAt = older.IssuedAt + int64(advertisementTTL/time.Second)
	resignAdvertisement(t, &older, key)
	if err := n.discovery.accept([]advertisement{older}, now); err != nil {
		t.Fatal(err)
	}
	if n.discovery.records[id].ad.Sequence != a.Sequence {
		t.Fatal("replayed advertisement replaced newer state")
	}
	conflict := cloneAdvertisement(a)
	conflict.Storage = false
	resignAdvertisement(t, &conflict, key)
	if err := n.discovery.accept([]advertisement{conflict}, now); err == nil {
		t.Fatal("same-sequence equivocation accepted")
	}
	if err := n.discovery.accept([]advertisement{a, a}, now); err == nil {
		t.Fatal("duplicate identities in one exchange accepted")
	}
	if err := n.discovery.accept([]advertisement{a}, now.Add(advertisementTTL+time.Second)); err == nil {
		t.Fatal("expired replay accepted")
	}
}

func TestDiscoveryAdvertisementAddressRestrictions(t *testing.T) {
	n, _ := localNode(t, false, nil)
	now := time.Now()
	a, key := fixtureAdvertisement(t, n, now, net.IPv4(9, 9, 9, 9))
	valid := a.Addresses[0]
	if _, err := validateAdvertisement(a, n.networkName, n.genesisHash, false, now); err != nil {
		t.Fatal(err)
	}
	end := "/p2p/" + a.PeerID
	cases := map[string]string{
		"loopback":        "/ip4/" + net.IPv4(127, 0, 0, 1).String() + "/tcp/4242" + end,
		"private":         "/ip4/" + net.IPv4(10, 0, 0, 1).String() + "/tcp/4242" + end,
		"link_local":      "/ip4/" + net.IPv4(169, 254, 1, 2).String() + "/tcp/4242" + end,
		"ipv6_loopback":   "/ip6/" + net.IPv6loopback.String() + "/tcp/4242" + end,
		"unspecified":     "/ip4/" + net.IPv4zero.String() + "/tcp/4242" + end,
		"dns_rebinding":   "/dns4/example.com/tcp/4242" + end,
		"zero_port":       "/ip4/" + net.IPv4(9, 9, 9, 9).String() + "/tcp/0" + end,
		"other_transport": "/ip4/" + net.IPv4(9, 9, 9, 9).String() + "/udp/4242/quic-v1" + end,
		"overlong":        valid + string(bytes.Repeat([]byte("x"), maxAdvertisementSize)),
	}
	for name, addr := range cases {
		t.Run(name, func(t *testing.T) {
			bad := cloneAdvertisement(a)
			bad.Addresses = []string{addr}
			resignAdvertisement(t, &bad, key)
			if _, err := validateAdvertisement(bad, n.networkName, n.genesisHash, false, now); err == nil {
				t.Fatal("unsafe discovery address accepted")
			}
		})
	}
	relay, _ := fixtureAdvertisement(t, n, now, net.IPv4(8, 8, 8, 8))
	a.Addresses = []string{fmt.Sprintf("/ip4/%s/tcp/4242/p2p/%s/p2p-circuit/p2p/%s", net.IPv4(8, 8, 8, 8).String(), relay.PeerID, a.PeerID)}
	resignAdvertisement(t, &a, key)
	r, err := validateAdvertisement(a, n.networkName, n.genesisHash, false, now)
	if err != nil || len(r.groups) != 2 {
		t.Fatalf("valid relay was not bounded by both IP prefix and relay identity: %v", err)
	}
}

func TestDiscoveryCacheAndPrefixBounds(t *testing.T) {
	n, _ := localNode(t, false, nil)
	now := time.Now()
	for i := 0; i < maxCandidates+5; i++ {
		a, _ := fixtureAdvertisement(t, n, now, net.IPv4(127, 0, 0, 1))
		if err := n.discovery.accept([]advertisement{a}, now); err != nil {
			t.Fatal(err)
		}
	}
	if len(n.discovery.records) != maxCandidates {
		t.Fatalf("cache grew beyond fixed bound: %d", len(n.discovery.records))
	}
	next := now.Add(advertisementTTL + time.Second)
	a, _ := fixtureAdvertisement(t, n, next, net.IPv4(127, 0, 0, 1))
	if err := n.discovery.accept([]advertisement{a}, next); err != nil {
		t.Fatal(err)
	}
	if len(n.discovery.records) != 1 {
		t.Fatal("expired advertisements retained cache capacity")
	}

	// The public validator can be exercised without dialing any public address.
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	public, err := New(ctx, Config{Network: "prefix-tests", GenesisHash: hashData([]byte("prefix test genesis")), Listen: []string{fmt.Sprintf("/ip4/%s/tcp/0", net.IPv4(127, 0, 0, 1).String())}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = public.Close() })
	for i := 0; i < maxPrefixPeers+1; i++ {
		a, _ := fixtureAdvertisement(t, public, now, net.IPv4(8, 8, 8, byte(i+1)))
		if err := public.discovery.accept([]advertisement{a}, now); err != nil {
			t.Fatal(err)
		}
	}
	if len(public.discovery.records) != maxPrefixPeers {
		t.Fatalf("public prefix diversity limit not enforced: %d", len(public.discovery.records))
	}
}

func TestDiscoveryRateAndFrameBounds(t *testing.T) {
	n, _ := localNode(t, false, nil)
	now := time.Now()
	if !n.discovery.admitRequest(n.h.ID(), now) || n.discovery.admitRequest(n.h.ID(), now.Add(time.Millisecond)) {
		t.Fatal("per-peer discovery rate limit failed")
	}
	var budget minuteBudget
	for i := 0; i < maxDiscoveryDials; i++ {
		if !budget.take(now, maxDiscoveryDials) {
			t.Fatal("dial budget denied too early")
		}
	}
	if budget.take(now, maxDiscoveryDials) {
		t.Fatal("unbounded automatic discovery dialing")
	}
	if !budget.take(now.Add(time.Minute), maxDiscoveryDials) {
		t.Fatal("dial budget did not reset")
	}
	ads := make([]advertisement, maxExchangeRecords+2)
	if err := n.discovery.accept(ads, now); err == nil {
		t.Fatal("oversized advertisement batch accepted")
	}
	self, _ := fixtureAdvertisement(t, n, now, net.IPv4(127, 0, 0, 1))
	var response exchangeResponse
	response.Version = wireVersion
	response.Self = self
	response.Nonce = make([]byte, 32)
	for i := 0; i < maxExchangeRecords; i++ {
		a, _ := fixtureAdvertisement(t, n, now, net.IPv4(127, 0, 0, 1))
		response.Peers = append(response.Peers, a)
	}
	var b bytes.Buffer
	if err := writeFrame(&b, response); err != nil {
		t.Fatal(err)
	}
	if b.Len() > maxHeader+4 {
		t.Fatal("discovery response escaped frame bound")
	}
}

func TestPeerExchangeRejectsBorrowedIdentity(t *testing.T) {
	server, _ := localNode(t, false, nil)
	attacker, _ := localNode(t, false, nil)
	victim, _ := localNode(t, false, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	info, err := parseAddress(server.Addresses()[0], true)
	if err != nil {
		t.Fatal(err)
	}
	if err = attacker.h.Connect(ctx, *info); err != nil {
		t.Fatal(err)
	}
	s, err := attacker.h.NewStream(ctx, server.h.ID(), server.discovery.protocol)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_ = s.SetDeadline(time.Now().Add(2 * time.Second))
	stolen, err := victim.discovery.selfAdvertisement(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	req := exchangeRequest{Version: wireVersion, Network: server.networkName, GenesisHash: server.genesisHash, Nonce: make([]byte, 32), Self: stolen}
	if err = writeFrame(s, req); err != nil {
		t.Fatal(err)
	}
	var reply exchangeResponse
	if err = readFrame(s, &reply); err == nil {
		t.Fatal("valid signature borrowed from another stream identity accepted")
	}
	server.discovery.mu.Lock()
	_, exists := server.discovery.records[victim.h.ID()]
	server.discovery.mu.Unlock()
	if exists {
		t.Fatal("borrowed identity entered cache")
	}
}

func TestPeerExchangeRejectsResponseReplayAndForeignGenesis(t *testing.T) {
	server, _ := localNode(t, false, nil)
	client, _ := localNode(t, false, nil)
	server.h.SetStreamHandler(server.discovery.protocol, func(s network.Stream) {
		defer s.Close()
		_ = s.SetDeadline(time.Now().Add(2 * time.Second))
		var req exchangeRequest
		if readFrame(s, &req) != nil {
			return
		}
		self, err := server.discovery.selfAdvertisement(time.Now())
		if err != nil {
			return
		}
		nonce := append([]byte(nil), req.Nonce...)
		nonce[0] ^= 1
		_ = writeFrame(s, exchangeResponse{Version: wireVersion, Nonce: nonce, Self: self})
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.Connect(ctx, server.Addresses()[0]); err == nil {
		t.Fatal("response nonce replay accepted")
	}
	if _, err := New(ctx, Config{AllowPrivate: true, Network: server.networkName, GenesisHash: hashData([]byte("foreign genesis")), Bootstrap: server.Addresses()[:1], Listen: []string{fmt.Sprintf("/ip4/%s/tcp/0", net.IPv4(127, 0, 0, 1).String())}}); err == nil {
		t.Fatal("foreign genesis negotiated discovery")
	}
	if _, err := New(ctx, Config{}); err == nil {
		t.Fatal("public networking allowed unpinned genesis")
	}
}

func TestAdvertisementAddressOrderIsCanonical(t *testing.T) {
	n, _ := localNode(t, false, nil)
	now := time.Now()
	a, key := fixtureAdvertisement(t, n, now, net.IPv4(127, 0, 0, 1))
	a.Addresses = append(a.Addresses, fmt.Sprintf("/ip4/%s/tcp/4243/p2p/%s", net.IPv4(127, 0, 0, 1).String(), a.PeerID))
	sort.Strings(a.Addresses)
	resignAdvertisement(t, &a, key)
	if _, err := validateAdvertisement(a, n.networkName, n.genesisHash, true, now); err != nil {
		t.Fatal(err)
	}
	a.Addresses[0], a.Addresses[1] = a.Addresses[1], a.Addresses[0]
	resignAdvertisement(t, &a, key)
	if _, err := validateAdvertisement(a, n.networkName, n.genesisHash, true, now); err == nil {
		t.Fatal("noncanonical signed address order accepted")
	}
}
