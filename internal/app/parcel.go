package app

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/chainnet"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/parcel"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

const maxOutbox = 64
const mailEscrowStatus = "Held by encrypted mailbox · awaiting recipient"
const mailPendingStatus = "Waiting for recipient or mailbox · automatic retry every minute"
const maxOutboxRecord = 92_000_000

var errSpentParcelNonce = errors.New("saved payment nonce was consumed by another transaction; no new fee signed")

type ParcelQuote struct {
	Token     string `json:"token"`
	Recipient string `json:"recipient"`
	Fee       string `json:"fee"`
	Gift      string `json:"gift"`
	Total     string `json:"total"`
	Size      int    `json:"size"`
}
type pendingParcel struct {
	quote   ParcelQuote
	contact parcel.Contact
	raw     []byte
	gift    ledger.Amount
	created time.Time
}
type paidParcel struct {
	Custodians []string           `json:"custodians,omitempty"`
	Escrowed   bool               `json:"escrowed,omitempty"`
	Contact    parcel.Contact     `json:"contact"`
	Raw        []byte             `json:"raw"`
	Tx         ledger.Transaction `json:"tx"`
	Delivered  bool               `json:"delivered"`
	// Unsent is true only while it is known that no network delivery was attempted.
	// Older records default to false and use authenticated remote recall.
	Unsent        bool `json:"unsent,omitempty"`
	RecallPending bool `json:"recall_pending,omitempty"`
	// Each acknowledgement is retained independently in the encrypted recall
	// marker. The recipient and the relays may never be online together.
	RecallCleared      []string `json:"recall_cleared,omitempty"`
	RecallAcknowledged bool     `json:"recall_acknowledged,omitempty"`
}
type OutboxItem struct {
	Recipient     string `json:"recipient"`
	RecallPending bool   `json:"recallPending"`
	ID            string `json:"id"`
	Status        string `json:"status"`
}
type ParcelPreview struct {
	Text string `json:"text"`
	Name string `json:"name"`
	Size int    `json:"size"`
}

func (s *Service) MyContact() (string, error) {
	s.op.RLock()
	defer s.op.RUnlock()
	if e := s.assertRunning(); e != nil {
		return "", e
	}
	c, e := s.rpc.Contact()
	if e != nil {
		return "", e
	}
	return c.Encode()
}

// PrepareParcel reads only an explicitly selected local file and encrypts it
// before the quote is returned. No transfer or payment takes place here.
func (s *Service) PrepareParcel(expectedAddress, text, attachment, giftText string) (ParcelQuote, error) {
	defer s.bulk.priority.BeginPayment()()
	s.op.RLock()
	defer s.op.RUnlock()
	if e := s.assertRunning(); e != nil {
		return ParcelQuote{}, e
	}
	ctx, cancel := context.WithTimeout(s.ctx, 60*time.Second)
	defer cancel()
	c, e := s.rpc.ResolveContact(chainnet.WithWalletPriority(ctx), strings.TrimSpace(expectedAddress))
	if e != nil {
		return ParcelQuote{}, e
	}
	address := wallet.AddressFromPublicKey(c.PublicKey)
	if !wallet.ValidateAddress(expectedAddress) || address != expectedAddress {
		return ParcelQuote{}, errors.New("contact differs from the independently verified recipient IBR address")
	}
	if len(text) > parcel.MaxText {
		return ParcelQuote{}, errors.New("message exceeds 16 KiB")
	}
	var gift ledger.Amount
	if giftText != "" {
		gift, e = ledger.ParseAmount(giftText)
		if e != nil {
			return ParcelQuote{}, e
		}
	}
	p := parcel.Payload{Text: text}
	if attachment != "" {
		p.Name = filepath.Base(attachment)
		p.File, e = localfs.Read(attachment, parcel.MaxAttachment)
		if e != nil {
			return ParcelQuote{}, e
		}
		defer clear(p.File)
	}
	hosts := s.rpc.MailHosts(ctx, c.PeerID, p.EstimatedWireBytes())
	if len(hosts) == 0 && c.PeerID != s.rpc.Node.ID() {
		probe, cancel := context.WithTimeout(ctx, 5*time.Second)
		routeErr := s.rpc.Node.ResolvePeer(probe, c.PeerID)
		var binding chainnet.Identity
		if routeErr == nil {
			binding, routeErr = s.rpc.GetIdentity(probe, c.PeerID)
		}
		cancel()
		if routeErr != nil || !bytes.Equal(binding.PublicKey, c.PublicKey) {
			return ParcelQuote{}, errors.New("recipient unavailable and no mailbox confirmed enough free space yet. Reconnect a storage peer and try again. No payment was created")
		}
	}
	raw, e := parcel.SealForHosts(c, s.wallet.PublicKey(), s.wallet.Sign, p, hosts)
	if e != nil {
		return ParcelQuote{}, e
	}
	fee, _ := policy.ParcelFee(uint64(len(raw)))
	if gift > ledger.MaxSupply-ledger.Amount(fee) {
		return ParcelQuote{}, errors.New("gift plus fee exceeds supply")
	}
	total := gift + ledger.Amount(fee)
	token, e := randomID(16)
	if e != nil {
		return ParcelQuote{}, e
	}
	q := ParcelQuote{token, address, ledger.FormatAmount(ledger.Amount(fee)), ledger.FormatAmount(gift), ledger.FormatAmount(total), len(raw)}
	s.quoteMu.Lock()
	defer s.quoteMu.Unlock()
	if s.parcelQuotes == nil {
		s.parcelQuotes = make(map[string]*pendingParcel)
	}
	totalBytes := len(raw)
	for key, previous := range s.parcelQuotes {
		if time.Since(previous.created) > 15*time.Minute {
			delete(s.parcelQuotes, key)
			continue
		}
		totalBytes += len(previous.raw)
	}
	if len(s.parcelQuotes) >= 32 || totalBytes > 128<<20 {
		return ParcelQuote{}, errors.New("too many open parcel quotes")
	}
	s.parcelQuotes[token] = &pendingParcel{q, c, raw, gift, time.Now()}
	return q, nil
}
func safeParcelID(id string) bool {
	b, e := hex.DecodeString(id)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == id
}
func (s *Service) outboxPath() string { return filepath.Join(s.dir, "parcel-outbox") }
func (s *Service) outboxWrite(id string, p paidParcel) error {
	if !safeParcelID(id) || p.Tx.ID() != id {
		return errors.New("invalid outbox id")
	}
	b, e := json.Marshal(p)
	if e != nil {
		return e
	}
	defer clear(b)
	seed := s.wallet.Seed()
	defer clear(seed)
	cipher, e := localfs.Seal(seed, b, "parcel-outbox")
	if e != nil {
		return e
	}
	if len(cipher) > maxOutboxRecord {
		return errors.New("outbox record too large")
	}
	suffix := ".enc"
	if p.RecallPending {
		suffix = ".recall"
	}
	return localfs.AtomicWrite(filepath.Join(s.outboxPath(), id+suffix), cipher)
}
func (s *Service) outboxRead(id string) (paidParcel, error) {
	var p paidParcel
	if !safeParcelID(id) {
		return p, errors.New("invalid outbox id")
	}
	// The small recall marker takes precedence even if the process exited
	// after persisting it but before unlinking the encrypted outbox copy.
	b, e := localfs.Read(filepath.Join(s.outboxPath(), id+".recall"), 64<<10)
	recalling := e == nil
	if os.IsNotExist(e) {
		b, e = localfs.Read(filepath.Join(s.outboxPath(), id+".enc"), maxOutboxRecord)
	}
	if e != nil {
		return p, e
	}
	seed := s.wallet.Seed()
	defer clear(seed)
	plain, e := localfs.Open(seed, b, "parcel-outbox")
	if e != nil {
		return p, e
	}
	defer clear(plain)
	if e = json.Unmarshal(plain, &p); e != nil {
		return p, e
	}
	if p.Tx.ID() != id || p.Tx.Kind != ledger.PrivateDelivery || p.RecallPending != recalling || p.Tx.Sender() != s.wallet.Address() {
		return p, errors.New("outbox commitment mismatch")
	}
	if recalling {
		if len(p.Raw) != 0 {
			return p, errors.New("recall contains a payload")
		}
	} else if p.Escrowed {
		if len(p.Raw) != 0 || len(p.Custodians) == 0 || len(p.Custodians) > 2 {
			return p, errors.New("invalid stored delivery record")
		}
	} else if !(p.Delivered && len(p.Raw) == 0) && (p.Tx.ContractID != parcel.Commitment(p.Raw) || p.Tx.DeliveryBytes != uint64(len(p.Raw))) {
		return p, errors.New("saved parcel does not match payment")
	}
	if e = p.Tx.Verify(s.cfg.Network.Ledger); e != nil {
		return p, e
	}
	if e = p.Contact.Verify(ledger.GenesisID(s.cfg.Network.Ledger)); e != nil || wallet.AddressFromPublicKey(p.Contact.PublicKey) != p.Tx.To {
		return p, errors.New("outbox recipient mismatch")
	}
	return p, nil
}

// PayParcel persists a single signed payment and the exact ciphertext before
// submitting. On ambiguous network errors retry the saved record, not a new fee.
func (s *Service) PayParcel(token string) (SendResult, error) {
	defer s.bulk.priority.BeginPayment()()
	s.op.RLock()
	defer s.op.RUnlock()
	if e := s.assertRunning(); e != nil {
		return SendResult{}, e
	}
	ctx, cancel := context.WithTimeout(s.ctx, 45*time.Second)
	defer cancel()
	authority := s.cfg.Network.AuthorityPeerID
	if _, e := s.rpc.Sync(chainnet.WithWalletPriority(ctx), authority); e != nil {
		return SendResult{}, e
	}
	result, tx, err := s.approveParcel(ctx, token)
	if err != nil || tx == nil {
		return result, err
	}
	if _, err := s.rpc.Submit(ctx, authority, *tx); err != nil {
		result.Status = "Payment saved locally. The outbox will retry this same payment automatically."
	}
	return result, nil
}

// Serialize nonce selection and the durable outbox write. Network reads and
// submission must not hold up independent wallet approvals or upload staging.
func (s *Service) approveParcel(ctx context.Context, token string) (SendResult, *ledger.Transaction, error) {
	s.spend.Lock()
	defer s.spend.Unlock()
	if err := ctx.Err(); err != nil {
		return SendResult{}, nil, err
	}
	s.quoteMu.Lock()
	q := s.parcelQuotes[token]
	s.quoteMu.Unlock()
	if q == nil || q.quote.Token != token || time.Since(q.created) > 15*time.Minute {
		return SendResult{}, nil, errors.New("parcel quote expired; prepare it again")
	}
	if e := localfs.PrivateDir(s.outboxPath()); e != nil {
		return SendResult{}, nil, e
	}
	entries, e := os.ReadDir(s.outboxPath())
	if e != nil {
		return SendResult{}, nil, e
	}
	// A locally saved unconfirmed payment must be reconciled before signing a
	// new delivery. The devnet already permits only one pending nonce per sender.
	active := 0
	waiting := s.walletQueueBusy() || s.storagePaymentPending()
	for _, f := range entries {
		n := f.Name()
		if strings.HasSuffix(n, ".queue") {
			active++
			waiting = true
			continue
		}
		if len(n) == 68 && strings.HasSuffix(n, ".enc") && safeParcelID(n[:64]) {
			p, e := s.outboxRead(n[:64])
			if os.IsNotExist(e) {
				continue
			}
			if e != nil {
				return SendResult{}, nil, e
			}
			if p.RecallPending {
				continue
			}
			active++
			if _, ok := s.ledger.ConfirmedTransaction(p.Tx.ID()); !ok && p.Tx.Nonce > s.ledger.Nonce(s.wallet.Address()) {
				waiting = true
			}
		}
	}
	if active >= maxOutbox {
		return SendResult{}, nil, errors.New("outbox full; recall an existing delivery to free space")
	}
	approved, e := ledger.ParseAmount(q.quote.Total)
	if e != nil {
		return SendResult{}, nil, e
	}
	if e = s.reserveApproval(approved); e != nil {
		return SendResult{}, nil, e
	}
	if waiting {
		result, err := s.enqueueDelivery(q)
		if err == nil {
			s.quoteMu.Lock()
			delete(s.parcelQuotes, token)
			s.quoteMu.Unlock()
		}
		return result, nil, err
	}
	tx, e := ledger.NewPrivateDelivery(s.cfg.Network.Ledger, s.wallet, q.quote.Recipient, parcel.Commitment(q.raw), uint64(len(q.raw)), q.gift, s.ledger.Nonce(s.wallet.Address())+1)
	if e != nil {
		return SendResult{}, nil, e
	}
	if s.ledger.Balance(s.wallet.Address()) < tx.Amount {
		return SendResult{}, nil, errors.New("insufficient confirmed IBR for fee and gift")
	}
	id := tx.ID()
	if e = s.outboxWrite(id, paidParcel{Contact: q.contact, Raw: q.raw, Tx: tx, Unsent: true}); e != nil {
		return SendResult{}, nil, e
	}
	s.quoteMu.Lock()
	delete(s.parcelQuotes, token)
	s.quoteMu.Unlock()
	return SendResult{id, "Payment saved. Delivery starts automatically after confirmation."}, &tx, nil
}

func (s *Service) Outbox() ([]OutboxItem, error) {
	s.op.RLock()
	defer s.op.RUnlock()
	if e := s.assertRunning(); e != nil {
		return nil, e
	}
	entries, e := os.ReadDir(s.outboxPath())
	if os.IsNotExist(e) {
		return []OutboxItem{}, nil
	}
	if e != nil {
		return nil, e
	}
	out := []OutboxItem{}
	seen := make(map[string]bool)
	for _, f := range entries {
		n := f.Name()
		id, suffix, _ := strings.Cut(n, ".")
		if suffix == "queue" && safeParcelID(id) {
			q, err := s.queuedDelivery(id)
			if os.IsNotExist(err) {
				continue
			}
			if err != nil {
				return nil, err
			}
			out = append(out, OutboxItem{ID: id, Recipient: wallet.AddressFromPublicKey(q.Contact.PublicKey), Status: "Queued for payment"})
			continue
		}
		if (suffix != "enc" && suffix != "recall") || !safeParcelID(id) || seen[id] {
			continue
		}
		seen[id] = true
		p, e := s.outboxRead(id)
		if os.IsNotExist(e) {
			// A background confirmation may remove a marker after ReadDir.
			continue
		}
		if e != nil {
			return nil, e
		}
		status := "Awaiting payment"
		if p.RecallPending {
			status = p.recallStatus()
		} else if p.Delivered {
			status = "Delivered"
		} else if p.Escrowed {
			status = mailEscrowStatus
		} else if _, ok := s.ledger.ConfirmedTransaction(p.Tx.ID()); ok {
			if p.Unsent {
				status = "Paid — ready to deliver"
			} else {
				status = mailPendingStatus
			}
		} else if p.Tx.Nonce <= s.ledger.Nonce(s.wallet.Address()) {
			status = "Nonce conflict — not delivered"
		}
		out = append(out, OutboxItem{ID: id, Status: status, Recipient: p.Tx.To, RecallPending: p.RecallPending})
	}
	return out, nil
}
func (s *Service) RetryParcel(id string) (string, error) {
	s.op.RLock()
	defer s.op.RUnlock()
	if err := s.assertRunning(); err != nil {
		return "", err
	}
	return s.retryDeliveryLocked(id)
}
func (s *Service) parcelWork(id string) *sync.Mutex {
	return &s.deliveryWork[crc32.ChecksumIEEE([]byte(id))%uint32(len(s.deliveryWork))]
}

func (s *Service) retryDeliveryLocked(id string) (string, error) {
	if !safeParcelID(id) {
		return "", errors.New("invalid delivery ID")
	}
	lock := s.parcelWork(id)
	lock.Lock()
	defer lock.Unlock()
	if _, err := os.Stat(filepath.Join(s.outboxPath(), id+".queue")); err == nil {
		ctx, cancel := context.WithTimeout(s.ctx, 45*time.Second)
		defer cancel()
		return s.advanceQueued(ctx, id)
	} else if !os.IsNotExist(err) {
		return "", err
	}
	p, e := s.outboxRead(id)
	if e != nil {
		return "", e
	}
	if p.RecallPending {
		return s.finishRecall(s.ctx, id, p)
	}
	if p.Delivered {
		return "Already delivered", nil
	}
	ctx, cancel := context.WithTimeout(s.ctx, 26*time.Minute)
	defer cancel()
	authority := s.cfg.Network.AuthorityPeerID
	// Delivery and receipt collection need only the already verified payment.
	// A temporarily unavailable quorum must not stall a paid message.
	if _, ok := s.ledger.ConfirmedTransaction(id); !ok {
		if _, e = s.rpc.Sync(chainnet.WithWalletPriority(ctx), authority); e != nil {
			return "", e
		}
	}
	if _, ok := s.ledger.ConfirmedTransaction(id); !ok {
		if p.Tx.Nonce <= s.ledger.Nonce(s.wallet.Address()) {
			return "", errSpentParcelNonce
		}
		if _, e = s.rpc.Submit(ctx, authority, p.Tx); e != nil {
			return "", e
		}
		return "Payment queued; wait for a confirmed block", nil
	}
	if p.Unsent {
		p.Unsent = false
		if e = s.outboxWrite(id, p); e != nil {
			return "", e
		}
	}
	if p.Escrowed {
		if !s.rpc.DeliveredMail(ctx, id, p.Contact, p.Custodians) {
			return mailEscrowStatus, nil
		}
	} else if e = s.rpc.Deliver(ctx, p.Contact, id, p.Raw); e != nil {
		directErr := e
		packet, err := parcel.Parse(p.Raw, ledger.GenesisID(s.cfg.Network.Ledger))
		if err != nil {
			return "", err
		}
		hosts := packet.Header.Custodians
		if len(hosts) == 0 {
			return mailPendingStatus, directErr
		}
		// Record every possible storage location before network IO, even when a
		// custody acknowledgement may be lost. Recall retries each of these peers.
		p.Custodians = hosts
		if err = s.outboxWrite(id, p); err != nil {
			return "", err
		}
		accepted := false
		for _, host := range hosts {
			if err = s.rpc.DepositMail(ctx, host, id, p.Contact, p.Raw); err == nil {
				accepted = true
			}
		}
		if !accepted {
			return mailPendingStatus, directErr
		}
		clear(p.Raw)
		p.Raw = nil
		p.Escrowed = true
		if err = s.outboxWrite(id, p); err != nil {
			return "", err
		}
		return mailEscrowStatus, nil
	}
	p.Delivered = true
	clear(p.Raw)
	p.Raw = nil
	if e = s.outboxWrite(id, p); e != nil {
		return "", e
	}
	return "Delivered and acknowledged by recipient", nil
}
func (s *Service) ParcelInbox() ([]chainnet.InboxItem, error) {
	s.op.RLock()
	defer s.op.RUnlock()
	if e := s.assertRunning(); e != nil {
		return nil, e
	}
	return s.rpc.Inbox()
}
func (s *Service) ReadParcel(id string) (ParcelPreview, error) {
	s.op.RLock()
	defer s.op.RUnlock()
	if e := s.assertRunning(); e != nil {
		return ParcelPreview{}, e
	}
	p, e := s.rpc.ReadParcel(id)
	if e != nil {
		return ParcelPreview{}, e
	}
	defer clear(p.File)
	return ParcelPreview{p.Text, p.Name, len(p.File)}, nil
}

// No automatic attachment execution, no sender-supplied local destination.
func (s *Service) SaveParcelAttachment(id, dest string) error {
	s.op.RLock()
	defer s.op.RUnlock()
	if e := s.assertRunning(); e != nil {
		return e
	}
	p, e := s.rpc.ReadParcel(id)
	if e != nil {
		return e
	}
	defer clear(p.File)
	if p.Name == "" {
		return errors.New("no attachment")
	}
	f, e := os.CreateTemp(filepath.Dir(dest), ".ibr-parcel-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = f.Chmod(0600); e != nil {
		return e
	}
	if _, e = io.Copy(f, bytes.NewReader(p.File)); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Link(f.Name(), dest)
}
