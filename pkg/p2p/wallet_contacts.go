package p2p

import (
	"context"
	"crypto/ed25519"
	"errors"
	"sync"
	"time"

	"brivacoin.local/ibr/internal/meshcontact"
	"brivacoin.local/ibr/internal/peercontact"
	"github.com/libp2p/go-libp2p/core/peer"
)

type WalletOnionBridges interface {
	Bridge(peerID, hostname string) (string, error)
	Forget(peerID string)
}

type walletContactExchange struct {
	seeds    []meshcontact.Seed
	book     *peercontact.Book
	mu       sync.Mutex
	hostname string
	self     peercontact.Record
	refresh  chan struct{}
}

// RunWalletContacts publishes this node's own signed introduction and
// restores other participants' introductions even when the seed is offline.
func (n *Node) RunWalletContacts(ctx context.Context, hostname string, bridges WalletOnionBridges) error {
	c := &n.walletContacts
	if c.book == nil || bridges == nil || n.relayPaths == nil || !n.relayPaths.participant {
		return errors.New("wallet onion discovery requires a private Tor node and a contact book")
	}
	c.mu.Lock()
	if c.hostname != "" {
		c.mu.Unlock()
		return errors.New("wallet meeting point already started")
	}
	raw, err := n.discovery.key.Raw()
	if err == nil {
		c.self, err = peercontact.Sign(ed25519.PrivateKey(raw), n.genesisHash, hostname, time.Now())
	}
	if err != nil {
		c.mu.Unlock()
		return err
	}
	c.hostname = hostname
	c.refresh = make(chan struct{}, 1)
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.hostname = ""
		c.refresh = nil
		c.self = peercontact.Record{}
		c.mu.Unlock()
	}()
	run, cancel := context.WithCancel(ctx)
	stopWithNode := context.AfterFunc(n.ctx, cancel)
	defer stopWithNode()
	defer cancel()
	n.walletContactLoop(run, bridges)
	return nil
}

func (n *Node) ownWalletContact() *peercontact.Record {
	c := &n.walletContacts
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hostname == "" {
		return nil
	}
	now := time.Now()
	if now.Sub(time.Unix(c.self.IssuedAt, 0)) >= time.Hour {
		raw, err := n.discovery.key.Raw()
		if err != nil {
			return nil
		}
		r, err := peercontact.Sign(ed25519.PrivateKey(raw), n.genesisHash, c.hostname, now)
		if err != nil {
			return nil
		}
		c.self = r
	}
	r := c.self
	r.PublicKey = append([]byte(nil), r.PublicKey...)
	r.Signature = append([]byte(nil), r.Signature...)
	return &r
}

// WalletOnionContact returns a signed routing hint, never a storage or wallet
// entitlement. Libp2p independently verifies the destination before use.
func (n *Node) WalletOnionContact(id string) (peercontact.Record, bool) {
	if id == n.ID() {
		if r := n.ownWalletContact(); r != nil {
			return *r, true
		}
	} else if b := n.walletContacts.book; b != nil {
		for _, r := range b.List(time.Now()) {
			if r.PeerID == id {
				return r, true
			}
		}
	}
	return peercontact.Record{}, false
}

func (n *Node) receiveContacts(remote peer.ID, own *peercontact.Record, others []peercontact.Record) error {
	if own == nil && len(others) == 0 {
		return nil
	}
	book := n.walletContacts.book
	if book == nil || len(others) > maxExchangeRecords || (own != nil && own.PeerID != remote.String()) {
		return errors.New("invalid wallet introduction response")
	}
	records := append([]peercontact.Record(nil), others...)
	if own != nil {
		records = append(records, *own)
	}
	now := time.Now()
	seen := map[string]bool{}
	for _, record := range records {
		if record.PeerID == n.ID() || seen[record.PeerID] {
			return errors.New("duplicate or self wallet introduction")
		}
		if err := record.Verify(n.genesisHash, now); err != nil {
			return err
		}
		seen[record.PeerID] = true
	}
	for _, record := range records {
		if err := book.Put(record, now); err != nil {
			return err
		}
	}
	n.refreshWalletRoutes()
	return nil
}

// Wake the sole bridge manager. Its dial bounds and cooldowns apply even if
// several operations try to reach the same peer simultaneously.
func (n *Node) refreshWalletRoutes() {
	c := &n.walletContacts
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case c.refresh <- struct{}{}:
	default:
	}
}

func (n *Node) contactSample(remote peer.ID) []peercontact.Record {
	b := n.walletContacts.book
	if b == nil {
		return nil
	}
	records := b.List(time.Now())
	byPeer := make(map[peer.ID]peercontact.Record, len(records))
	ids := make([]peer.ID, 0, len(records))
	for _, r := range records {
		id, _ := peer.Decode(r.PeerID)
		if id != remote && id != n.h.ID() {
			byPeer[id] = r
			ids = append(ids, id)
		}
	}
	shuffledIDs(ids)
	if len(ids) > maxExchangeRecords {
		ids = ids[:maxExchangeRecords]
	}
	out := make([]peercontact.Record, 0, len(ids))
	for _, id := range ids {
		out = append(out, byPeer[id])
	}
	return out
}

// A participant uses only authenticated, unexpired v3 records. Never dial an IP
// or port from gossip. Limit each round and rotate over unavailable endpoints.
func (n *Node) walletContactLoop(ctx context.Context, bridges WalletOnionBridges) {
	n.walletContacts.mu.Lock()
	refresh := n.walletContacts.refresh
	n.walletContacts.mu.Unlock()
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	installed := map[string]string{}
	defer func() {
		for id := range installed {
			n.ForgetOnionBridge(id)
			bridges.Forget(id)
		}
	}()
	// A cold or sleeping seed can take 25 seconds to dial. Do not wait for
	// it before servicing another contact. Keep the total dial count bounded
	// and retry no more than once every eight seconds per peer.
	const maxPending = 3
	finished := make(chan string, maxPending)
	pending := map[string]bool{}
	nextDial := map[string]time.Time{}
	var attempts sync.WaitGroup
	defer attempts.Wait()
	cursor := 0
	for {
		records := n.walletContacts.book.Routes(time.Now())
		// Permanent profile contacts are dial hints only. Authentication still
		// happens in the libp2p handshake and the genesis-specific exchange.
		// Prefer newer signed records when a pinned peer rotates its service.
		present := make(map[string]bool, len(records))
		for _, r := range records {
			present[r.PeerID] = true
		}
		for _, s := range n.walletContacts.seeds {
			if !present[s.PeerID] {
				records = append(records, peercontact.Record{PeerID: s.PeerID, Hostname: s.Hostname})
			}
		}
		live := make(map[string]string, len(records))
		for _, r := range records {
			live[r.PeerID] = r.Hostname
		}
		now := time.Now()
		for id, hostname := range installed {
			if pending[id] {
				continue
			}
			if live[id] != hostname || !n.renewWalletBridge(id, now) {
				n.ForgetOnionBridge(id)
				bridges.Forget(id)
				delete(installed, id)
			}
		}
		for id, until := range nextDial {
			if !now.Before(until) {
				delete(nextDial, id)
			}
		}
		tried := 0
		for i := 0; i < len(records) && tried < maxPending && len(pending) < maxPending; i++ {
			if ctx.Err() != nil {
				break
			}
			cursor %= len(records)
			r := records[cursor]
			cursor++
			if r.PeerID == n.ID() || pending[r.PeerID] || now.Before(nextDial[r.PeerID]) || n.HasWalletOnionConnection(r.PeerID) {
				continue
			}
			tried++
			nextDial[r.PeerID] = now.Add(8 * time.Second)
			endpoint, err := bridges.Bridge(r.PeerID, r.Hostname)
			if err != nil {
				continue
			}
			installed[r.PeerID] = r.Hostname
			pending[r.PeerID] = true
			attempts.Add(1)
			go func() {
				defer attempts.Done()
				defer func() { finished <- r.PeerID }()
				call, cancel := context.WithTimeout(ctx, 30*time.Second)
				defer cancel()
				if n.ConnectOnionBridge(call, r.PeerID, endpoint) == nil && n.HasWalletOnionConnection(r.PeerID) {
					id, _ := peer.Decode(r.PeerID)
					_ = n.discovery.exchange(call, id, true)
				}
			}()
		}
		select {
		case id := <-finished:
			delete(pending, id)
		case <-ctx.Done():
			return
		case <-refresh:
		case <-ticker.C:
		}
	}
}

// PublicPeerHints exports only this user's own Tor meeting point. Other
// wallets' private introductions never enter this public distribution file.
func (n *Node) PublicPeerHints() ([]byte, error) {
	c := &n.walletContacts
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hostname == "" || n.ctx.Err() != nil {
		return nil, errors.New("Wait for the local Tor service to start, then try again.")
	}
	raw, err := n.discovery.key.Raw()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	r, err := peercontact.SignHint(ed25519.PrivateKey(raw), n.genesisHash, c.hostname, now)
	if err != nil {
		return nil, err
	}
	return peercontact.EncodeHints([]peercontact.Record{r}, n.genesisHash, now)
}
