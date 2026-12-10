package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/chainnet"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/parcel"
	"brivacoin.local/ibr/pkg/wallet"
)

// The user approved this exact encrypted envelope, recipient and gift. An
// unsigned draft consumes no nonce and can be cancelled without leaving a gap.
type queuedDelivery struct {
	Contact parcel.Contact
	Raw     []byte
	Gift    ledger.Amount
}

func (s *Service) enqueueDelivery(q *pendingParcel) (SendResult, error) {
	id := parcel.Commitment(q.raw)
	d := queuedDelivery{q.contact, q.raw, q.gift}
	data, e := json.Marshal(d)
	if e != nil {
		return SendResult{}, e
	}
	defer clear(data)
	seed := s.wallet.Seed()
	defer clear(seed)
	blob, e := localfs.Seal(seed, data, "delivery-queue")
	if e != nil {
		return SendResult{}, e
	}
	if e = localfs.AtomicWrite(filepath.Join(s.outboxPath(), id+".queue"), blob); e != nil {
		return SendResult{}, e
	}
	return SendResult{id, "Queued for payment after the preceding transaction confirms."}, nil
}
func (s *Service) queuedDelivery(id string) (queuedDelivery, error) {
	var d queuedDelivery
	if !safeParcelID(id) {
		return d, errors.New("invalid queued delivery")
	}
	data, e := localfs.Read(filepath.Join(s.outboxPath(), id+".queue"), maxOutboxRecord)
	if e != nil {
		return d, e
	}
	seed := s.wallet.Seed()
	defer clear(seed)
	raw, e := localfs.Open(seed, data, "delivery-queue")
	if e != nil {
		return d, e
	}
	defer clear(raw)
	if e = json.Unmarshal(raw, &d); e != nil {
		return d, e
	}
	if parcel.Commitment(d.Raw) != id || d.Contact.Verify(ledger.GenesisID(s.cfg.Network.Ledger)) != nil {
		return d, errors.New("invalid saved delivery")
	}
	return d, nil
}

// A signed envelope can coexist briefly with its draft across a crash.
func (s *Service) removeQueuedShadow(commit string) error {
	// Never remove a draft and its signed copy while a worker is resolving
	// the same crash residue inside signQueuedDelivery.
	s.spend.Lock()
	defer s.spend.Unlock()
	if !safeParcelID(commit) {
		return errors.New("invalid envelope commitment")
	}
	err := os.Remove(filepath.Join(s.outboxPath(), commit+".queue"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}
func (s *Service) paidDraftID(commit string) (string, error) {
	entries, e := os.ReadDir(s.outboxPath())
	if e != nil {
		return "", e
	}
	for _, f := range entries {
		id, ok := strings.CutSuffix(f.Name(), ".enc")
		if !ok || !safeParcelID(id) {
			continue
		}
		p, e := s.outboxRead(id)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return "", e
		}
		if p.Tx.ContractID == commit {
			return id, nil
		}
	}
	return "", nil
}

// Original signed payments always take precedence over unsigned drafts. If
// interrupted between writing the signed record and unlinking the draft,
// the envelope commitment identifies the original payment on recovery.
func (s *Service) advanceQueued(ctx context.Context, id string) (string, error) {
	defer s.bulk.priority.BeginPayment()()
	ctx = chainnet.WithWalletPriority(ctx)
	if _, err := s.rpc.Sync(ctx, s.cfg.Network.AuthorityPeerID); err != nil {
		return "", err
	}
	status, tx, err := s.signQueuedDelivery(ctx, id)
	if err != nil || tx == nil {
		return status, err
	}
	_, err = s.rpc.Submit(ctx, s.cfg.Network.AuthorityPeerID, *tx)
	return status, err
}

func (s *Service) signQueuedDelivery(ctx context.Context, id string) (string, *ledger.Transaction, error) {
	s.spend.Lock()
	defer s.spend.Unlock()
	if err := ctx.Err(); err != nil {
		return "", nil, err
	}
	d, e := s.queuedDelivery(id)
	if e != nil {
		return "", nil, e
	}
	entries, e := os.ReadDir(s.outboxPath())
	if e != nil {
		return "", nil, e
	}
	pending := s.walletQueueBusy() || s.storagePaymentPending()
	for _, f := range entries {
		txid, ok := strings.CutSuffix(f.Name(), ".enc")
		if !ok || !safeParcelID(txid) {
			continue
		}
		p, e := s.outboxRead(txid)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return "", nil, e
		}
		if p.Tx.ContractID == id {
			return "Payment already saved", nil, os.Remove(filepath.Join(s.outboxPath(), id+".queue"))
		}
		if p.Tx.Nonce > s.ledger.Nonce(s.wallet.Address()) {
			pending = true
		}
	}
	if pending {
		return "Waiting for earlier payment confirmation", nil, nil
	}
	tx, e := ledger.NewPrivateDelivery(s.cfg.Network.Ledger, s.wallet, wallet.AddressFromPublicKey(d.Contact.PublicKey), id, uint64(len(d.Raw)), d.Gift, s.ledger.Nonce(s.wallet.Address())+1)
	if e != nil {
		return "", nil, e
	}
	if s.ledger.Balance(s.wallet.Address()) < tx.Amount {
		return "", nil, errors.New("waiting for enough confirmed IBR")
	}
	if e = s.outboxWrite(tx.ID(), paidParcel{Contact: d.Contact, Raw: d.Raw, Tx: tx, Unsent: true}); e != nil {
		return "", nil, e
	}
	if e = os.Remove(filepath.Join(s.outboxPath(), id+".queue")); e != nil {
		return "", nil, e
	}
	return "Payment saved for delivery", &tx, nil
}

// Runs independently of desktop dialogs. TryLock lets Close cancel the
// worker and join it without waiting on its own shutdown lock.
func (s *Service) deliverPending(ctx context.Context) {
	defer s.wg.Done()
	// An offline recipient must not hold up block settlement or occupy one
	// of the two delivery workers while we retry an acknowledgement.
	s.wg.Go(func() { s.resumeRecalls(ctx) })
	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()
	// The worker only indexes filenames. A confirmed large attachment must
	// not be repeatedly decrypted simply to rediscover its delivered flag.
	finished := map[string]bool{}
	inflight := map[string]bool{}
	largeID := ""
	next := map[string]time.Time{}
	type outcome struct {
		id      string
		done    bool
		retryAt time.Time
	}
	results := make(chan outcome, 2)
	cursor := ""
	for {
		select {
		case <-ctx.Done():
			return
		case result := <-results:
			delete(inflight, result.id)
			if result.id == largeID {
				largeID = ""
			}
			if !result.retryAt.IsZero() {
				next[result.id] = result.retryAt
			}
			if result.done {
				finished[result.id] = true
			}
			continue
		case <-ticker.C:
		}
		if !s.op.TryRLock() {
			continue
		}
		entries, err := os.ReadDir(s.outboxPath())
		s.op.RUnlock()
		if err != nil {
			continue
		}
		ids := make([]string, 0, len(entries))
		large := make(map[string]bool)
		present := make(map[string]bool, len(entries))
		for _, entry := range entries {
			id, ext, ok := strings.Cut(entry.Name(), ".")
			if !ok || !safeParcelID(id) || (ext != "enc" && ext != "queue") {
				continue
			}
			present[id] = true
			if !finished[id] && !inflight[id] && !time.Now().Before(next[id]) {
				// The encrypted record is an upper bound on the payload size.
				// Keep one worker free for a new text, even when multiple
				// large deliveries are queued behind a slow connection.
				if info, e := entry.Info(); e == nil && info.Size() > 96<<10 {
					large[id] = true
				}
				ids = append(ids, id)
			}
		}
		for id := range next {
			if !present[id] {
				delete(next, id)
			}
		}
		for id := range finished {
			if !present[id] {
				delete(finished, id)
			}
		}
		// Rotate past previous attempts so an unreachable recipient cannot
		// permanently occupy the first position.
		start := 0
		for start < len(ids) && ids[start] <= cursor {
			start++
		}
		for offset := 0; offset < len(ids) && len(inflight) < cap(results); offset++ {
			id := ids[(start+offset)%len(ids)]
			if large[id] && largeID != "" {
				continue
			}
			if !s.op.TryRLock() {
				break
			}
			inflight[id] = true
			if large[id] {
				largeID = id
			}
			cursor = id
			// Each job holds its session read lock until network IO completes.
			// Close cancels the session before taking the matching write lock.
			go func() {
				defer s.op.RUnlock()
				start := time.Now()
				status, err := s.retryDeliveryLocked(id)
				done := status == "Already delivered" || status == "Delivered and acknowledged by recipient" || errors.Is(err, errSpentParcelNonce)
				var retryAt time.Time
				if status == mailPendingStatus || status == mailEscrowStatus {
					retryAt = start.Add(chainnet.MailRetryInterval)
				}
				select {
				case results <- outcome{id, done, retryAt}:
				case <-ctx.Done():
				}
			}()
		}
	}
}
