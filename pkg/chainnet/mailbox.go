package chainnet

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/parcel"
	"brivacoin.local/ibr/pkg/storage"
	"brivacoin.local/ibr/pkg/wallet"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

type custodyRecord struct {
	Contact parcel.Contact
	Chunks  []string
	Ready   bool
	Recall  []byte
	Receipt []byte
}

func (s *Service) mailProtocol() protocol.ID {
	return protocol.ID("/ibr/" + GenesisID(s.Ledger.Config()) + "/mailbox/1")
}
func (s *Service) mailDir() string { return filepath.Join(filepath.Dir(s.LedgerPath), "parcel-relay") }
func mailLease(id string) string   { return parcel.Commitment([]byte("IBR/custody/v1/" + id)) }
func (s *Service) readCustody(id string) (custodyRecord, error) {
	var r custodyRecord
	if !canonicalID(id) || s.LedgerPath == "" {
		return r, errors.New("invalid custody id")
	}
	b, err := localfs.Read(filepath.Join(s.mailDir(), id), 32<<10)
	if err != nil {
		return r, err
	}
	err = json.Unmarshal(b, &r)
	return r, err
}
func (s *Service) writeCustody(id string, r custodyRecord) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return localfs.AtomicWrite(filepath.Join(s.mailDir(), id), b)
}
func (s *Service) releaseCustody(id string, r *custodyRecord) error {
	for _, h := range r.Chunks {
		if err := s.Node.ReleaseMailChunk(h, mailLease(id)); err != nil {
			return err
		}
	}
	r.Chunks = nil
	return s.writeCustody(id, *r)
}
func (s *Service) acceptCustody(id string, raw []byte, c parcel.Contact) error {
	tx, err := VerifyDelivery(s.Ledger, id, raw)
	if err != nil {
		return err
	}
	if err = s.validContact(c); err != nil || wallet.AddressFromPublicKey(c.PublicKey) != tx.To {
		return errors.New("invalid custody recipient")
	}
	p, err := parcel.Parse(raw, GenesisID(s.Ledger.Config()))
	if err != nil {
		return err
	}
	if !slices.Contains(p.Header.Custodians, s.Node.ID()) {
		return errors.New("this host is not covered by the payment")
	}
	s.mailMu.Lock()
	defer s.mailMu.Unlock()
	if _, err := os.Lstat(s.mailCancellation(id)); err == nil {
		return errors.New("mail has been recalled")
	} else if !os.IsNotExist(err) {
		return err
	}
	r, err := s.readCustody(id)
	if err == nil {
		if len(r.Recall) > 0 {
			return errors.New("mail has been recalled")
		}
		if r.Ready || len(r.Receipt) > 0 {
			return nil
		}
	} else if !os.IsNotExist(err) {
		return err
	} else {
		files, e := os.ReadDir(s.mailDir())
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		if len(files) >= 64 {
			// Reclaim an old proof early when the mailbox fills. The recipient keeps
			// proving delivery after deleting a message locally.
			oldest := ""
			var oldestTime time.Time
			for _, entry := range files {
				record, e := s.readCustody(entry.Name())
				if e != nil || len(record.Receipt) == 0 || len(record.Chunks) > 0 {
					continue
				}
				info, e := entry.Info()
				if e == nil && (oldest == "" || info.ModTime().Before(oldestTime)) {
					oldest = entry.Name()
					oldestTime = info.ModTime()
				}
			}
			if oldest == "" {
				return errors.New("offline mailbox is full")
			}
			if err = os.Remove(filepath.Join(s.mailDir(), oldest)); err != nil {
				return err
			}
		}
	}
	chunks := (len(raw) + storage.ShardSize - 1) / storage.ShardSize
	if len(r.Chunks) == 0 && uint64(chunks) > s.Node.FreeStorageSlots() {
		return errors.New("insufficient shared space")
	}
	r = custodyRecord{Contact: c}
	for i := 0; i < len(raw); i += storage.ShardSize {
		chunk := raw[i:min(i+storage.ShardSize, len(raw))]
		r.Chunks = append(r.Chunks, parcel.Commitment(chunk))
	}
	if err = s.writeCustody(id, r); err != nil {
		return err
	}
	for i := 0; i < len(raw); i += storage.ShardSize {
		if err = s.Node.StoreMailChunk(raw[i:min(i+storage.ShardSize, len(raw))], mailLease(id)); err != nil {
			return err
		}
	}
	r.Ready = true
	return s.writeCustody(id, r)
}

// A signed envelope can name up to two custodians. One independent
// available host is sufficient. A busy RPC channel is not a full vault.
func (s *Service) MailHosts(ctx context.Context, recipient string, estimatedWireBytes int) []string {
	if estimatedWireBytes <= 0 {
		return nil
	}
	needed := (uint64(estimatedWireBytes) + storage.ShardSize - 1) / storage.ShardSize
	ctx, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()
	for round := 0; round < 3 && ctx.Err() == nil; round++ {
		peers := s.Node.Host().Network().Peers()
		if round > 0 {
			// Recheck signed storage announcements after a dropped connection.
			// Never infer remaining vault capacity from an advertisement.
			refresh, stop := context.WithTimeout(ctx, 2*time.Second)
			found, _ := s.Node.Discover(refresh)
			stop()
			peers = s.Node.Host().Network().Peers()
			for _, provider := range found {
				peers = append(peers, provider.ID)
			}
		}
		seen := map[string]bool{recipient: true, s.Node.ID(): true}
		var candidates []string
		for _, id := range peers {
			key := id.String()
			if !seen[key] {
				seen[key] = true
				candidates = append(candidates, key)
				if len(candidates) == 32 {
					break
				}
			}
		}
		hosts := make([]string, 0, 2)
		transient := false
		for start := 0; start < len(candidates) && ctx.Err() == nil; start += 4 {
			batch := candidates[start:min(start+4, len(candidates))]
			type result struct {
				host  string
				slots uint64
				err   error
			}
			replies := make(chan result, len(batch))
			for _, id := range batch {
				go func() {
					call, stop := context.WithTimeout(ctx, 4*time.Second)
					defer stop()
					capacity, err := s.call(call, id, request{Method: "mail-capacity"})
					replies <- result{id, capacity.FreeSlots, err}
				}()
			}
			for range batch {
				r := <-replies
				if r.err != nil {
					transient = true
					continue
				}
				if r.slots >= needed && r.slots <= uint64(storage.MaxCapacity/storage.ShardSize) && len(hosts) < 2 {
					hosts = append(hosts, r.host)
				}
			}
			if len(hosts) > 0 {
				return hosts
			}
		}
		// A live direct link needs no mailbox. Only rescan for a vanished
		// recipient or a busy third peer, avoiding delays for two online users.
		pid, err := peer.Decode(recipient)
		if !transient && err == nil && len(s.Node.Host().Network().ConnsToPeer(pid)) > 0 {
			break
		}
		if round == 2 || (round > 0 && !transient && len(candidates) > 0) {
			break
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Duration(round+1) * 350 * time.Millisecond):
		}
	}
	return nil
}

func (s *Service) DepositMail(ctx context.Context, host, id string, c parcel.Contact, raw []byte) error {
	tx, err := VerifyDelivery(s.Ledger, id, raw)
	if err != nil {
		return err
	}
	if tx.Sender() != s.wallet.Address() || tx.To != wallet.AddressFromPublicKey(c.PublicKey) {
		return errors.New("invalid mailbox parties")
	}
	pid, err := peer.Decode(host)
	if err != nil {
		return err
	}
	encoded, err := c.Encode()
	if err != nil {
		return err
	}
	metadata := make([]byte, 2+len(encoded))
	binary.BigEndian.PutUint16(metadata, uint16(len(encoded)))
	copy(metadata[2:], encoded)
	return s.sendEnvelope(ctx, pid, s.mailProtocol(), id, raw, metadata)
}
func (s *Service) mailReceipt(id string) response {
	if !canonicalID(id) || s.LedgerPath == "" {
		return response{Error: "invalid receipt id"}
	}
	tx, ok := s.Ledger.ConfirmedTransaction(id)
	if !ok || tx.Kind != ledger.PrivateDelivery {
		return response{Error: "unconfirmed parcel"}
	}
	if tx.To == s.wallet.Address() {
		s.parcelMu.Lock()
		defer s.parcelMu.Unlock()
		err := s.checkParcelAvailable(id)
		domain := "delivered"
		if errors.Is(err, errRecalledParcel) {
			domain = "recall-ack"
		} else if !errors.Is(err, errDeletedInboxParcel) {
			if err != nil {
				return response{Error: "cannot check inbox"}
			}
			if _, err = os.Lstat(filepath.Join(s.inboxPath(), id+".parcel")); err != nil {
				return response{Error: "awaiting delivery"}
			}
		}
		return response{RecallAck: s.wallet.Sign(recallBytes(domain, GenesisID(s.Ledger.Config()), id))}
	}
	s.mailMu.Lock()
	defer s.mailMu.Unlock()
	r, err := s.readCustody(id)
	if err != nil || len(r.Receipt) == 0 {
		return response{Error: "awaiting recipient"}
	}
	return response{RecallAck: r.Receipt}
}
func (s *Service) signedMailReceipt(ctx context.Context, host, id, domain string, c parcel.Contact) ([]byte, error) {
	resp, err := s.call(ctx, host, request{Method: "mail-receipt", MailID: id})
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(c.PublicKey, recallBytes(domain, GenesisID(s.Ledger.Config()), id), resp.RecallAck) {
		return nil, errors.New("unverified recipient receipt")
	}
	return resp.RecallAck, nil
}
func (s *Service) DeliveredMail(ctx context.Context, id string, c parcel.Contact, hosts []string) bool {
	return s.hasMailReceipt(ctx, id, c, append(append([]string{}, hosts...), c.PeerID), "delivered")
}

// RecalledMail verifies a recipient-signed tombstone relayed while the sender
// was offline. A relay's own statement of erasure is not a recipient receipt.
func (s *Service) RecalledMail(ctx context.Context, id string, c parcel.Contact, hosts []string) bool {
	return s.hasMailReceipt(ctx, id, c, hosts, "recall-ack")
}

func (s *Service) hasMailReceipt(ctx context.Context, id string, c parcel.Contact, hosts []string, domain string) bool {
	for _, host := range hosts {
		_, err := peer.Decode(host)
		if err != nil {
			continue
		}
		call, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, err = s.signedMailReceipt(call, host, id, domain, c)
		cancel()
		if err == nil {
			return true
		}
	}
	return false
}
func (s *Service) mailCancellation(id string) string {
	return filepath.Join(filepath.Dir(s.LedgerPath), "parcel-relay-cancelled", id)
}

// A recall may overtake a deposit whose ciphertext is still being received.
// Keep this marker longer than any accepted stream. A bounded cache refuses
// additional recalls when full so a sender cannot mistake failure for erasure.
func (s *Service) cancelIncomingMail(id string, signature []byte) error {
	path := s.mailCancellation(id)
	if _, err := os.Stat(path); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	files, err := os.ReadDir(filepath.Dir(path))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(files) >= 128 {
		live := 0
		for _, f := range files {
			info, e := f.Info()
			if e == nil && time.Since(info.ModTime()) > 2*parcelTimeout && canonicalID(f.Name()) {
				if e = os.Remove(s.mailCancellation(f.Name())); e == nil {
					continue
				}
			}
			live++
		}
		if live >= 128 {
			return errors.New("pending recall limit reached")
		}
	}
	return localfs.AtomicWrite(path, signature)
}
func (s *Service) mailRecall(req *parcelRecallRequest) response {
	if req == nil || !canonicalID(req.ID) || s.LedgerPath == "" {
		return response{Error: "invalid recall"}
	}
	tx, ok := s.Ledger.ConfirmedTransaction(req.ID)
	if !ok || tx.Kind != ledger.PrivateDelivery || !ed25519.Verify(tx.PublicKey, recallBytes("recall", GenesisID(s.Ledger.Config()), req.ID), req.Signature) {
		return response{Error: "invalid signed recall"}
	}
	s.mailMu.Lock()
	defer s.mailMu.Unlock()
	r, err := s.readCustody(req.ID)
	if os.IsNotExist(err) {
		if err = s.cancelIncomingMail(req.ID, req.Signature); err != nil {
			return response{Error: "cannot record recall"}
		}
		return response{Accepted: "absent"}
	}
	if err != nil {
		return response{Error: "cannot inspect custody"}
	}
	if len(r.Recall) == 0 {
		r.Recall = req.Signature
		r.Receipt = nil
		if err = s.writeCustody(req.ID, r); err != nil {
			return response{Error: "cannot persist recall"}
		}
	}
	if err = s.releaseCustody(req.ID, &r); err != nil {
		return response{Error: "cannot release ciphertext"}
	}
	return response{Accepted: "recalled", RecallAck: r.Receipt}
}
func (s *Service) RecallMailHost(ctx context.Context, host, id string) error {
	resp, err := s.call(ctx, host, request{Method: "mail-recall", ParcelRecall: &parcelRecallRequest{ID: id, Signature: s.wallet.Sign(recallBytes("recall", GenesisID(s.Ledger.Config()), id))}})
	if err != nil {
		return err
	}
	if resp.Accepted != "recalled" && resp.Accepted != "absent" {
		return errors.New("mail host did not confirm removal")
	}
	return nil
}

// A returning wallet may have the transport connection before it has the
// payment block. Wait for its ledger during this attempt before transferring a
// large envelope. Only an authenticated receipt can release the stored bytes.
func (s *Service) relayReceipt(ctx context.Context, id string, c parcel.Contact) (proof []byte, ready bool) {
	probe, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	for {
		resp, err := s.call(probe, c.PeerID, request{Method: "mail-receipt", MailID: id})
		if err == nil {
			for _, domain := range []string{"delivered", "recall-ack"} {
				if ed25519.Verify(c.PublicKey, recallBytes(domain, GenesisID(s.Ledger.Config()), id), resp.RecallAck) {
					return resp.RecallAck, true
				}
			}
			return nil, false
		}
		if resp.Error == "awaiting delivery" {
			return nil, true
		}
		if resp.Error != "" && resp.Error != "unconfirmed parcel" {
			return nil, false
		}
		select {
		case <-probe.Done():
			return nil, false
		case <-time.After(time.Second):
		}
	}
}

func (s *Service) relayMail(ctx context.Context, id string) {
	s.mailMu.Lock()
	r, err := s.readCustody(id)
	if err != nil {
		s.mailMu.Unlock()
		return
	}
	if len(r.Receipt) > 0 || (!r.Ready && len(r.Recall) == 0) {
		if len(r.Chunks) > 0 {
			err = s.releaseCustody(id, &r)
		}
		// Delivery proof is also persistently available from the recipient, including
		// after local deletion. Keep it on the relay for returning senders for a day.
		stat, e := os.Stat(filepath.Join(s.mailDir(), id))
		if err == nil && (len(r.Receipt) == 0 || (e == nil && time.Since(stat.ModTime()) > 24*time.Hour)) {
			_ = os.Remove(filepath.Join(s.mailDir(), id))
		}
		s.mailMu.Unlock()
		return
	}
	s.mailMu.Unlock()
	pid, err := peer.Decode(r.Contact.PeerID)
	if err != nil {
		return
	}
	if len(s.Node.Host().Network().ConnsToPeer(pid)) == 0 {
		probe, cancel := context.WithTimeout(ctx, 5*time.Second)
		err = s.Node.ResolvePeer(probe, r.Contact.PeerID)
		if err == nil {
			_, err = s.GetIdentity(probe, r.Contact.PeerID)
		}
		cancel()
		if err != nil {
			return
		}
	}
	var proof []byte
	if len(r.Recall) > 0 {
		resp, e := s.call(ctx, pid.String(), request{Method: "recall-parcel", ParcelRecall: &parcelRecallRequest{ID: id, Signature: r.Recall}})
		if e != nil || !ed25519.Verify(r.Contact.PublicKey, recallBytes("recall-ack", GenesisID(s.Ledger.Config()), id), resp.RecallAck) {
			return
		}
		proof = resp.RecallAck
	} else {
		var ready bool
		proof, ready = s.relayReceipt(ctx, id, r.Contact)
		if !ready {
			return
		}
		if len(proof) == 0 {
			var raw []byte
			for _, hash := range r.Chunks {
				part, e := s.Node.ReadMailChunk(hash)
				if e != nil {
					return
				}
				raw = append(raw, part...)
			}
			if _, err := VerifyDelivery(s.Ledger, id, raw); err != nil {
				return
			}
			if err = s.forwardParcel(ctx, r.Contact, id, raw); err != nil {
				return
			}
			proof, err = s.signedMailReceipt(ctx, pid.String(), id, "delivered", r.Contact)
			if err != nil {
				return
			}
		}
	}
	s.mailMu.Lock()
	defer s.mailMu.Unlock()
	now, err := s.readCustody(id)
	if err != nil || (len(now.Recall) > 0) != (len(r.Recall) > 0) {
		return
	}
	now.Receipt = proof
	if err = s.writeCustody(id, now); err != nil {
		return
	}
	_ = s.releaseCustody(id, &now)
}

// MailRetryInterval is shared by senders and custodians. A fresh connection
// can wake the relay sooner than the regular one-minute retry.
const MailRetryInterval = time.Minute

type mailAttempt struct {
	at        time.Time
	connected bool
	recall    bool
}

func (a mailAttempt) due(now time.Time, connected, recall bool) bool {
	return a.at.IsZero() || !now.Before(a.at.Add(MailRetryInterval)) || (connected && !a.connected) || (recall && !a.recall)
}

func (s *Service) runMail() {
	defer s.wg.Done()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	lastAnnounce := time.Time{}
	attempts := map[string]mailAttempt{}
	running := map[string]string{}
	busy := map[string]bool{}
	// Do not let one slow attachment block every other recipient or contact
	// publication. No child uses node or vault state after Close returns.
	var workers sync.WaitGroup
	defer workers.Wait()
	finished := make(chan string, 3)
	publishing := false
	for {
		select {
		case <-s.ctx.Done():
			return
		case id := <-finished:
			if id == "" {
				publishing = false
			} else {
				delete(busy, running[id])
				delete(running, id)
			}
			continue
		case <-ticker.C:
		}
		if !publishing && time.Since(lastAnnounce) >= 30*time.Second {
			publishing = true
			lastAnnounce = time.Now()
			workers.Go(func() { s.publishContact(); finished <- "" })
		}
		files, err := os.ReadDir(s.mailDir())
		if err != nil {
			continue
		}
		now := time.Now()
		present := make(map[string]bool, len(files))
		for _, entry := range files {
			if s.ctx.Err() != nil {
				return
			}
			id := entry.Name()
			if !canonicalID(id) {
				continue
			}
			present[id] = true
			if running[id] != "" || len(running) >= 2 {
				continue
			}
			r, err := s.readCustody(id)
			if err != nil {
				continue
			}
			pid, err := peer.Decode(r.Contact.PeerID)
			if err != nil || busy[r.Contact.PeerID] {
				continue
			}
			connected := len(s.Node.Host().Network().ConnsToPeer(pid)) > 0
			recall := len(r.Recall) > 0
			last := attempts[id]
			if !last.due(now, connected, recall) {
				// Observe disconnects even between attempts.
				if !connected && last.connected {
					last.connected = false
					attempts[id] = last
				}
				continue
			}
			attempts[id] = mailAttempt{at: now, connected: connected, recall: recall}
			running[id] = r.Contact.PeerID
			busy[r.Contact.PeerID] = true
			workers.Go(func() { s.relayMail(s.ctx, id); finished <- id })
		}
		for id := range attempts {
			if !present[id] {
				delete(attempts, id)
			}
		}
	}
}
