package p2p

// Discovery is intentionally peer exchange, not a distributed hash table. No
// content key is routed to identities selected by XOR distance. Signed, short-
// lived advertisements propagate through existing authenticated connections.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"time"

	"brivacoin.local/ibr/internal/peercontact"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	ma "github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"
)

const (
	wireVersion          = 2
	advertisementTTL     = 10 * time.Minute
	advertisementRefresh = time.Minute
	advertisementSkew    = 30 * time.Second
	exchangeTimeout      = 5 * time.Second
	exchangeCooldown     = 500 * time.Millisecond
	exchangeInterval     = 30 * time.Second
	maxAdvertisementAddr = 2
	maxAdvertisementSize = 512
	maxExchangeRecords   = 8
	maxExchangeFanout    = 4
	maxPrefixPeers       = 4
	maxExchangePerMinute = 64
	maxDiscoveryDials    = 8
)

// advertisement is self-signed by the Ed25519 key that determines PeerID.
// Sequence is a Unix nanosecond timestamp; its seconds must equal IssuedAt.
// Expiry is fixed relative to issue time, so accepting a newer record cannot
// later resurrect an older, longer-lived one after cache pruning.
type advertisement struct {
	Version     uint8    `json:"version"`
	Network     string   `json:"network"`
	GenesisHash string   `json:"genesis_hash"`
	PeerID      string   `json:"peer_id"`
	PublicKey   []byte   `json:"public_key"`
	Sequence    uint64   `json:"sequence"`
	IssuedAt    int64    `json:"issued_at"`
	ExpiresAt   int64    `json:"expires_at"`
	Storage     bool     `json:"storage"`
	Addresses   []string `json:"addresses"`
	Signature   []byte   `json:"signature,omitempty"`
}

func (a advertisement) signingBytes() []byte {
	a.Signature = nil
	b, _ := json.Marshal(a) // A fixed struct with no unsupported field types.
	return append([]byte("IBR/peer-advertisement/v0.2\x00"), b...)
}

func cloneAdvertisement(a advertisement) advertisement {
	a.PublicKey = append([]byte(nil), a.PublicKey...)
	a.Signature = append([]byte(nil), a.Signature...)
	if a.Addresses != nil {
		a.Addresses = append([]string{}, a.Addresses...)
	}
	return a
}

type exchangeRequest struct {
	Version     uint8         `json:"version"`
	Network     string        `json:"network"`
	GenesisHash string        `json:"genesis_hash"`
	Nonce       []byte        `json:"nonce"`
	Self        advertisement `json:"self"`
	Contact     *peercontact.Record `json:"wallet_contact,omitempty"`
}

type exchangeResponse struct {
	Version uint8           `json:"version"`
	Nonce   []byte          `json:"nonce"`
	Self    advertisement   `json:"self"`
	Peers   []advertisement `json:"peers"`
	Contact *peercontact.Record `json:"wallet_contact,omitempty"`
	Contacts []peercontact.Record `json:"wallet_contacts,omitempty"`
}

type peerRecord struct {
	ad     advertisement
	info   peer.AddrInfo
	groups []string
}

type minuteBudget struct {
	start time.Time
	used  int
}

func (b *minuteBudget) take(now time.Time, limit int) bool {
	if b.start.IsZero() || now.Before(b.start) || now.Sub(b.start) >= time.Minute {
		b.start, b.used = now, 0
	}
	if b.used >= limit {
		return false
	}
	b.used++
	return true
}

type peerExchange struct {
	node           *Node
	key            libcrypto.PrivKey
	protocol       protocol.ID
	mu             sync.Mutex
	self           advertisement
	records        map[peer.ID]peerRecord
	nextIncoming   map[peer.ID]time.Time
	nextOutgoing   map[peer.ID]time.Time
	active         map[peer.ID]bool
	inboundBudget  minuteBudget
	outboundBudget minuteBudget
	dialBudget     minuteBudget
	lastRefresh    time.Time
	round          chan struct{}
	slots          chan struct{}
}

func newPeerExchange(n *Node, key libcrypto.PrivKey) *peerExchange {
	return &peerExchange{
		node: n, key: key,
		protocol: protocol.ID("/ibr/v0.2/" + n.networkName + "/" + n.genesisHash + "/peer-exchange"),
		records:  make(map[peer.ID]peerRecord), nextIncoming: make(map[peer.ID]time.Time),
		nextOutgoing: make(map[peer.ID]time.Time), active: make(map[peer.ID]bool),
		round: make(chan struct{}, 1), slots: make(chan struct{}, 2),
	}
}

// advertisementAddress only accepts canonical IP/TCP endpoints, optionally
// through one explicitly named circuit relay. DNS is intentionally absent from
// untrusted advertisements: it would obscure prefix diversity and permit DNS
// rebinding. Explicit operator-configured bootstrap hints still use parseAddress.
func advertisementAddress(raw string, id peer.ID, allowPrivate bool) (ma.Multiaddr, []string, error) {
	if len(raw) > maxAdvertisementSize {
		return nil, nil, errors.New("advertised address is too long")
	}
	info, err := parseAddress(raw, allowPrivate)
	if err != nil || info.ID != id || len(info.Addrs) != 1 {
		return nil, nil, errors.New("advertised address identity mismatch")
	}
	addr := info.Addrs[0]
	if addr.String()+"/p2p/"+id.String() != raw {
		return nil, nil, errors.New("advertised address is not canonical")
	}
	var codes []int
	var values []string
	ma.ForEach(addr, func(c ma.Component) bool {
		codes = append(codes, c.Protocol().Code)
		values = append(values, c.Value())
		return true
	})
	if (len(codes) != 2 && len(codes) != 4) || (codes[0] != ma.P_IP4 && codes[0] != ma.P_IP6) || codes[1] != ma.P_TCP {
		return nil, nil, errors.New("advertisements require IP/TCP addresses")
	}
	ip, err := netip.ParseAddr(values[0])
	if err != nil || ip.IsUnspecified() || ip.IsMulticast() {
		return nil, nil, errors.New("invalid advertised IP address")
	}
	port, err := strconv.ParseUint(values[1], 10, 16)
	if err != nil || port == 0 {
		return nil, nil, errors.New("invalid advertised TCP port")
	}
	if !allowPrivate && !manet.IsPublicAddr(addr) {
		return nil, nil, errors.New("private advertised address")
	}
	ip = ip.Unmap()
	prefixBits := 48
	if ip.Is4() {
		prefixBits = 24
	}
	groups := []string{netip.PrefixFrom(ip, prefixBits).Masked().String()}
	if len(codes) == 4 {
		if codes[2] != ma.P_P2P || codes[3] != ma.P_CIRCUIT {
			return nil, nil, errors.New("unsupported advertised relay path")
		}
		relay, err := peer.Decode(values[2])
		if err != nil || relay == id {
			return nil, nil, errors.New("invalid advertised relay identity")
		}
		groups = append(groups, "relay:"+relay.String())
	}
	return addr, groups, nil
}

func validateAdvertisement(a advertisement, networkName, genesisHash string, allowPrivate bool, now time.Time) (peerRecord, error) {
	if a.Version != wireVersion || a.Network != networkName || a.GenesisHash != genesisHash {
		return peerRecord{}, errors.New("advertisement belongs to another protocol or genesis")
	}
	if len(a.PublicKey) != ed25519.PublicKeySize || len(a.Signature) != ed25519.SignatureSize || len(a.Addresses) > maxAdvertisementAddr {
		return peerRecord{}, errors.New("invalid advertisement bounds")
	}
	unix := now.Unix()
	if a.IssuedAt <= 0 || a.IssuedAt < unix-int64(advertisementTTL/time.Second) || a.IssuedAt > unix+int64(advertisementSkew/time.Second) ||
		a.ExpiresAt != a.IssuedAt+int64(advertisementTTL/time.Second) || a.ExpiresAt <= unix || a.Sequence/1_000_000_000 != uint64(a.IssuedAt) {
		return peerRecord{}, errors.New("expired or invalid advertisement lifetime")
	}
	pub, err := libcrypto.UnmarshalEd25519PublicKey(a.PublicKey)
	if err != nil {
		return peerRecord{}, errors.New("invalid advertisement public key")
	}
	id, err := peer.IDFromPublicKey(pub)
	if err != nil || a.PeerID != id.String() {
		return peerRecord{}, errors.New("advertisement key does not determine peer identity")
	}
	if !ed25519.Verify(ed25519.PublicKey(a.PublicKey), a.signingBytes(), a.Signature) {
		return peerRecord{}, errors.New("invalid advertisement signature")
	}
	r := peerRecord{ad: cloneAdvertisement(a), info: peer.AddrInfo{ID: id}}
	groups := make(map[string]bool)
	for i, raw := range a.Addresses {
		if i > 0 && a.Addresses[i-1] >= raw {
			return peerRecord{}, errors.New("duplicate or unsorted advertised addresses")
		}
		addr, prefixes, err := advertisementAddress(raw, id, allowPrivate)
		if err != nil {
			return peerRecord{}, err
		}
		r.info.Addrs = append(r.info.Addrs, addr)
		for _, group := range prefixes {
			if !groups[group] {
				groups[group] = true
				r.groups = append(r.groups, group)
			}
		}
	}
	return r, nil
}

func (p *peerExchange) pruneLocked(now time.Time) {
	for id, r := range p.records {
		if r.ad.ExpiresAt <= now.Unix() {
			delete(p.records, id)
		}
	}
	for id, next := range p.nextIncoming {
		if !now.Before(next) {
			delete(p.nextIncoming, id)
		}
	}
	for id, next := range p.nextOutgoing {
		if !now.Before(next) && !p.active[id] {
			delete(p.nextOutgoing, id)
		}
	}
}

func (p *peerExchange) selfAdvertisement(now time.Time) (advertisement, error) {
	var addresses []string
	for _, raw := range p.node.Addresses() {
		if _, _, err := advertisementAddress(raw, p.node.h.ID(), p.node.allowPrivate); err == nil {
			addresses = append(addresses, raw)
		}
		if len(addresses) == maxAdvertisementAddr {
			break
		}
	}
	sort.Strings(addresses)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.self.Sequence != 0 && now.Unix()-p.self.IssuedAt < int64(advertisementRefresh/time.Second) &&
		now.Unix() >= p.self.IssuedAt && equalStrings(p.self.Addresses, addresses) {
		return cloneAdvertisement(p.self), nil
	}
	seq := uint64(now.UnixNano())
	if seq <= p.self.Sequence {
		seq = p.self.Sequence + 1
	}
	pub, err := p.key.GetPublic().Raw()
	if err != nil {
		return advertisement{}, err
	}
	a := advertisement{Version: wireVersion, Network: p.node.networkName, GenesisHash: p.node.genesisHash,
		PeerID: p.node.ID(), PublicKey: pub, Sequence: seq, IssuedAt: int64(seq / 1_000_000_000),
		Storage: p.node.vault != nil, Addresses: addresses}
	a.ExpiresAt = a.IssuedAt + int64(advertisementTTL/time.Second)
	a.Signature, err = p.key.Sign(a.signingBytes())
	if err != nil {
		return advertisement{}, err
	}
	p.self = a
	return cloneAdvertisement(a), nil
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// accept validates an entire bounded response before touching the cache. New
// identities never evict a live identity. A duplicate does not extend its TTL;
// old sequence numbers are ignored, while conflicting records at the same
// sequence are rejected. An honest forwarding peer can have an older cache.
func (p *peerExchange) accept(ads []advertisement, now time.Time) error {
	if len(ads) > maxExchangeRecords+1 {
		return errors.New("too many peer advertisements")
	}
	validated := make([]peerRecord, 0, len(ads))
	seen := make(map[peer.ID]bool)
	for _, a := range ads {
		r, err := validateAdvertisement(a, p.node.networkName, p.node.genesisHash, p.node.allowPrivate, now)
		if err != nil {
			return err
		}
		if paths := p.node.relayPaths; paths != nil {
			allowed := true
			for _, a := range r.info.Addrs {
				if !paths.isAdvertisedRoute(r.info.ID, a) {
					allowed = false
					break
				}
			}
			if !allowed { continue }
		}
		if r.info.ID == p.node.h.ID() || seen[r.info.ID] {
			return errors.New("duplicate or self peer advertisement")
		}
		seen[r.info.ID] = true
		validated = append(validated, r)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneLocked(now)
	for _, r := range validated {
		if old, ok := p.records[r.info.ID]; ok {
			if r.ad.Sequence == old.ad.Sequence && !bytes.Equal(r.ad.Signature, old.ad.Signature) {
				return errors.New("conflicting peer advertisement")
			}
		}
	}
	for _, r := range validated {
		if old, ok := p.records[r.info.ID]; ok {
			if r.ad.Sequence <= old.ad.Sequence {
				continue
			}
		} else if len(p.records) >= maxCandidates {
			continue // Refuse cache growth; do not discard established live peers.
		}
		if !p.node.allowPrivate && !p.withinDiversityLocked(r) {
			continue
		}
		p.records[r.info.ID] = r
	}
	return nil
}

func (p *peerExchange) withinDiversityLocked(r peerRecord) bool {
	for _, group := range r.groups {
		count := 0
		for id, other := range p.records {
			if id == r.info.ID {
				continue
			}
			for _, existing := range other.groups {
				if group == existing {
					count++
					break
				}
			}
		}
		if count >= maxPrefixPeers {
			return false
		}
	}
	return true
}

func shuffledIDs(ids []peer.ID) {
	// Selection is not ordered by a peer-controlled ID or content-key distance.
	for i := len(ids) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return
		}
		ids[i], ids[j.Int64()] = ids[j.Int64()], ids[i]
	}
}

func (p *peerExchange) responsePeers(remote peer.ID, now time.Time) []advertisement {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneLocked(now)
	ids := make([]peer.ID, 0, len(p.records))
	for id, r := range p.records {
		if id != remote && len(r.info.Addrs) > 0 {
			ids = append(ids, id)
		}
	}
	shuffledIDs(ids)
	if len(ids) > maxExchangeRecords {
		ids = ids[:maxExchangeRecords]
	}
	ads := make([]advertisement, 0, len(ids))
	for _, id := range ids {
		ads = append(ads, cloneAdvertisement(p.records[id].ad))
	}
	return ads
}

func (p *peerExchange) admitRequest(id peer.ID, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pruneLocked(now)
	if now.Before(p.nextIncoming[id]) || len(p.nextIncoming) >= maxCandidates || !p.inboundBudget.take(now, maxExchangePerMinute) {
		return false
	}
	p.nextIncoming[id] = now.Add(exchangeCooldown)
	return true
}

func (p *peerExchange) handle(s network.Stream) {
	cleanup, ok := p.node.admitStream(s)
	if !ok {
		_ = s.Reset()
		return
	}
	defer cleanup()
	if !p.admitRequest(s.Conn().RemotePeer(), time.Now()) {
		_ = s.Reset()
		return
	}
	if err := s.SetDeadline(time.Now().Add(exchangeTimeout)); err != nil {
		return
	}
	if err := s.Scope().ReserveMemory(128<<10, network.ReservationPriorityAlways); err != nil {
		_ = s.Reset()
		return
	}
	defer s.Scope().ReleaseMemory(128 << 10)
	var req exchangeRequest
	if err := readFrame(s, &req); err != nil {
		_ = s.Reset()
		return
	}
	if req.Version != wireVersion || req.Network != p.node.networkName || req.GenesisHash != p.node.genesisHash ||
		len(req.Nonce) != 32 || req.Self.PeerID != s.Conn().RemotePeer().String() {
		_ = s.Reset()
		return
	}
	if err := p.accept([]advertisement{req.Self}, time.Now()); err != nil {
		_ = s.Reset()
		return
	}
	extended := s.Protocol() == p.walletProtocol()
	if !extended && req.Contact != nil || p.node.receiveContacts(s.Conn().RemotePeer(), req.Contact, nil) != nil {
		_ = s.Reset()
		return
	}
	self, err := p.selfAdvertisement(time.Now())
	if err != nil {
		_ = s.Reset()
		return
	}
	remote := s.Conn().RemotePeer()
	reply := exchangeResponse{Version: wireVersion, Nonce: req.Nonce, Self: self, Peers: p.responsePeers(remote, time.Now())}
	if extended {
		reply.Contact, reply.Contacts = p.node.ownWalletContact(), p.node.contactSample(remote)
	}
	_ = writeFrame(s, reply)
}

func (p *peerExchange) walletProtocol() protocol.ID { return p.protocol + "/wallet-contacts/1" }

func (p *peerExchange) exchange(ctx context.Context, id peer.ID, force bool) error {
	if id == p.node.h.ID() {
		return nil
	}
	select {
	case p.slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-p.node.ctx.Done():
		return p.node.ctx.Err()
	}
	defer func() { <-p.slots }()
	now := time.Now()
	p.mu.Lock()
	p.pruneLocked(now)
	if p.active[id] || (!force && now.Before(p.nextOutgoing[id])) {
		p.mu.Unlock()
		return nil
	}
	if len(p.nextOutgoing) >= maxCandidates || !p.outboundBudget.take(now, maxExchangePerMinute) {
		p.mu.Unlock()
		return errors.New("peer exchange request budget exhausted")
	}
	p.nextOutgoing[id] = now.Add(exchangeCooldown)
	p.active[id] = true
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.active, id)
		// Start the cooldown after the exchange returns. This also covers
		// the receiver's cooldown when the outbound handshake took time.
		p.nextOutgoing[id] = time.Now().Add(exchangeCooldown)
		p.mu.Unlock()
	}()
	callCtx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()
	if !p.node.connected(id) {
		p.mu.Lock()
		r, known := p.records[id]
		allowed := known && len(r.info.Addrs) > 0 && p.dialBudget.take(time.Now(), maxDiscoveryDials)
		p.mu.Unlock()
		if !allowed {
			return errors.New("no signed dial hint or discovery dial budget exhausted")
		}
		// Untrusted peer exchange never appends an unbounded history of addresses.
		p.node.h.Peerstore().ClearAddrs(id)
		p.node.h.Peerstore().AddAddrs(id, r.info.Addrs, time.Until(time.Unix(r.ad.ExpiresAt, 0)))
		if err := p.node.h.Connect(network.WithAllowLimitedConn(callCtx, "authenticated circuit"), r.info); err != nil {
			return err
		}
	}
	protocols := []protocol.ID{p.protocol}
	if p.node.walletContacts.book != nil {
		protocols = []protocol.ID{p.walletProtocol(), p.protocol}
	}
	s, err := p.node.h.NewStream(network.WithAllowLimitedConn(callCtx, "authenticated peer exchange"), id, protocols...)
	if err != nil {
		return err
	}
	defer s.Close()
	deadline, _ := callCtx.Deadline()
	if err = s.SetDeadline(deadline); err != nil {
		_ = s.Reset()
		return err
	}
	stop := context.AfterFunc(callCtx, func() { _ = s.Reset() })
	defer stop()
	self, err := p.selfAdvertisement(time.Now())
	if err != nil {
		return err
	}
	nonce := make([]byte, 32)
	if _, err = rand.Read(nonce); err != nil {
		return err
	}
	req := exchangeRequest{Version: wireVersion, Network: p.node.networkName, GenesisHash: p.node.genesisHash, Nonce: nonce, Self: self}
	if s.Protocol() == p.walletProtocol() {
		req.Contact = p.node.ownWalletContact()
	}
	if err = writeFrame(s, req); err != nil {
		return err
	}
	var reply exchangeResponse
	if err = readFrame(s, &reply); err != nil {
		return err
	}
	if reply.Version != wireVersion || !bytes.Equal(reply.Nonce, nonce) || reply.Self.PeerID != id.String() || len(reply.Peers) > maxExchangeRecords {
		return errors.New("peer exchange response binding failed")
	}
	ads := append([]advertisement{reply.Self}, reply.Peers...)
	if err := p.accept(ads, time.Now()); err != nil {
		return err
	}
	if s.Protocol() != p.walletProtocol() && (reply.Contact != nil || len(reply.Contacts) != 0) {
		return errors.New("unnegotiated wallet introductions")
	}
	return p.node.receiveContacts(id, reply.Contact, reply.Contacts)
}

func (p *peerExchange) refresh(ctx context.Context) error {
	return p.refreshRound(ctx, false)
}

func (p *peerExchange) refreshRound(ctx context.Context, wait bool) error {
	select {
	case p.round <- struct{}{}:
	default:
		if !wait {
			return nil // Background discovery already has a round in progress.
		}
		select {
		case p.round <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		case <-p.node.ctx.Done():
			return p.node.ctx.Err()
		}
	}
	defer func() { <-p.round }()
	now := time.Now()
	p.mu.Lock()
	p.pruneLocked(now)
	eligible := p.lastRefresh.Add(exchangeCooldown)
	if wait {
		// The first bootstrap exchange happens outside the refresh loop.
		// Wait for its peer cooldown too before asking for a newly joined peer.
		for _, next := range p.nextOutgoing {
			if next.After(eligible) {
				eligible = next
			}
		}
	}
	if now.Before(eligible) {
		p.mu.Unlock()
		if !wait {
			return nil
		}
		timer := time.NewTimer(time.Until(eligible))
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-p.node.ctx.Done():
			return p.node.ctx.Err()
		case <-timer.C:
		}
		now = time.Now()
		p.mu.Lock()
		p.pruneLocked(now)
	}
	p.lastRefresh = now
	ids := make([]peer.ID, 0, len(p.records))
	for id, r := range p.records {
		if len(r.info.Addrs) > 0 || p.node.connected(id) {
			ids = append(ids, id)
		}
	}
	p.mu.Unlock()
	// If Tor briefly timed out during the first scoped exchange, its live
	// authenticated connection may not yet have a record. Retry that exchange
	// on the established stream before trying disconnected candidates.
	if p.node.relayPaths != nil && p.node.relayPaths.participant {
		listed := make(map[peer.ID]bool, len(ids))
		for _, id := range ids { listed[id] = true }
		for _, id := range p.node.h.Network().Peers() {
			if !listed[id] && p.node.HasWalletOnionConnection(id.String()) { ids = append(ids, id) }
		}
	}
	shuffledIDs(ids)
	// Prefer established authenticated connections; at most two new endpoints
	// may be contacted in one round, and at most eight per minute node-wide.
	sort.SliceStable(ids, func(i, j int) bool {
		return p.node.connected(ids[i]) && !p.node.connected(ids[j])
	})
	attempts, newDials := 0, 0
	for _, id := range ids {
		if attempts >= maxExchangeFanout {
			break
		}
		if !p.node.connected(id) {
			if newDials >= 2 {
				continue
			}
			newDials++
		}
		attempts++
		_ = p.exchange(ctx, id, false) // A failed peer cannot erase valid cached hints.
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	return nil
}

func (p *peerExchange) resolve(ctx context.Context, id peer.ID) error {
	lookup := func() bool {
		if p.node.connected(id) {
			return true
		}
		for _, address := range p.node.h.Peerstore().Addrs(id) {
			r := p.node.relayPaths
			if r == nil || r.isAdvertisedRoute(id, address) || r.isWalletBridge(id, address) {
				return true
			}
		}
		p.mu.Lock()
		p.pruneLocked(time.Now())
		r, ok := p.records[id]
		p.mu.Unlock()
		if !ok || len(r.info.Addrs) == 0 {
			return false
		}
		p.node.h.Peerstore().AddAddrs(id, r.info.Addrs, time.Until(time.Unix(r.ad.ExpiresAt, 0)))
		return true
	}
	if lookup() {
		return nil
	}
	if err := p.refreshRound(ctx, true); err != nil {
		return err
	}
	if lookup() {
		return nil
	}
	if p.node.relayPaths != nil && p.node.relayPaths.participant {
		// Tor contacts intentionally publish no TCP endpoint. Wake the bridge
		// manager when a verified introduction is known but the route is cold.
		_, known := p.node.WalletOnionContact(id.String())
		for _, seed := range p.node.walletContacts.seeds {
			if seed.PeerID == id.String() {
				known = true
				break
			}
		}
		if known {
			p.node.refreshWalletRoutes()
			return errors.New("known wallet is offline or reconnecting")
		}
	}
	return errors.New("peer has no authenticated discovery hint")
}

// Publish exchanges a self-signed presence record with a bounded sample of known
// peers. It publishes neither content hashes nor owner metadata. Successful
// return means the bounded round completed, not a guarantee of global delivery.
func (n *Node) Publish(ctx context.Context) error {
	if _, err := n.discovery.selfAdvertisement(time.Now()); err != nil {
		return err
	}
	return n.discovery.refresh(ctx)
}

func (n *Node) advertiseLoop() {
	defer n.wg.Done()
	ticker := time.NewTicker(exchangeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(n.ctx, 10*time.Second)
			_ = n.Publish(ctx)
			cancel()
		}
	}
}

// KnownStorageProviders returns a fresh shuffled snapshot of unexpired,
// signed storage hints without waiting for an exchange with remote peers.
// Callers must still check live capacity and the host's wallet binding.
func (n *Node) KnownStorageProviders() []peer.AddrInfo {
	return n.discovery.candidates(true)
}

// Discover returns signed, unexpired storage-provider hints learned through peer
// exchange. It is not a content DHT and cannot prove that any provider is online.
func (n *Node) Discover(ctx context.Context) ([]peer.AddrInfo, error) {
	if err := n.discovery.refresh(ctx); err != nil {
		return nil, err
	}
	return n.discovery.candidates(true), nil
}

// DiscoverContacts includes non-storage peers, whose signed wallet bindings
// are verified by the caller. Wait for one eligible exchange so a contact
// which joined immediately after this node can be found through its seed.
func (n *Node) DiscoverContacts(ctx context.Context) ([]peer.AddrInfo, error) {
	if err := n.discovery.refreshRound(ctx, true); err != nil {
		return nil, err
	}
	return n.discovery.candidates(false), nil
}

func (p *peerExchange) candidates(storageOnly bool) []peer.AddrInfo {
	p.mu.Lock()
	p.pruneLocked(time.Now())
	ids := make([]peer.ID, 0, len(p.records))
	for id, r := range p.records {
		if (!storageOnly || r.ad.Storage) && (len(r.info.Addrs) > 0 || p.node.HasWalletOnionConnection(id.String())) {
			ids = append(ids, id)
		}
	}
	shuffledIDs(ids)
	found := make([]peer.AddrInfo, 0, len(ids))
	for _, id := range ids {
		r := p.records[id]
		info := peer.AddrInfo{ID: id, Addrs: append([]ma.Multiaddr(nil), r.info.Addrs...)}
		found = append(found, info)
	}
	p.mu.Unlock()
	return found
}

// Scope exposes only the discovery domain, so status/reporting code can name
// the pinned scope without gaining access to identity keys.
func (n *Node) Scope() string { return fmt.Sprintf("ibr/v0.2/%s/%s", n.networkName, n.genesisHash) }
