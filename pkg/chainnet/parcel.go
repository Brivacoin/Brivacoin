package chainnet

// The direct delivery stream is distinct from the small JSON ledger RPC. A
// bounded binary frame avoids relaxing existing RPC complexity/string limits.
import (
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/parcel"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

const maxInbox = 64
const shortEnvelope = 64 << 10
const parcelTimeout = 25 * time.Minute

func (s *Service) parcelProtocol() protocol.ID {
	return protocol.ID("/ibr/" + GenesisID(s.Ledger.Config()) + "/parcel/1")
}
func (s *Service) parcelKey() (*ecdh.PrivateKey, error) {
	key, e := s.wallet.DeriveKey("direct-parcel-x25519/v1", nil)
	if e != nil {
		return nil, e
	}
	defer clear(key[:])
	return ecdh.X25519().NewPrivateKey(key[:])
}
func (s *Service) Contact() (parcel.Contact, error) {
	key, e := s.parcelKey()
	if e != nil {
		return parcel.Contact{}, e
	}
	return parcel.NewContact(GenesisID(s.Ledger.Config()), s.Node.ID(), nil, s.wallet.PublicKey(), key, s.wallet.Sign)
}
func (s *Service) inboxPath() string {
	return filepath.Join(filepath.Dir(s.LedgerPath), "parcel-inbox")
}
func canonicalID(id string) bool {
	b, e := hex.DecodeString(id)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == id
}

// The ledger commitment, actual wire length, parties, and sender signature
// must all agree. Neither a fabricated transaction nor a queue acknowledgement
// grants permission to deliver. No plaintext enters the ledger.
func VerifyDelivery(l *ledger.Ledger, id string, raw []byte) (ledger.Transaction, error) {
	tx, ok := l.ConfirmedTransaction(id)
	if !ok || tx.Kind != ledger.PrivateDelivery || tx.DeliveryBytes != uint64(len(raw)) || tx.ContractID != parcel.Commitment(raw) {
		return ledger.Transaction{}, errors.New("parcel payment is not confirmed or does not match")
	}
	p, e := parcel.Parse(raw, GenesisID(l.Config()))
	if e != nil {
		return ledger.Transaction{}, e
	}
	if wallet.AddressFromPublicKey(p.Header.Sender) != tx.Sender() || wallet.AddressFromPublicKey(p.Header.Recipient) != tx.To {
		return ledger.Transaction{}, errors.New("parcel payment parties differ")
	}
	return tx, nil
}
func (s *Service) handleParcel(stream network.Stream) {
	id := stream.Conn().RemotePeer()
	// Dedicated small-message slots prevent a large paid attachment from
	// blocking a short message from the same sender. Legacy peers still
	// use the original bounded protocol.
	short := stream.Protocol() == s.parcelProtocol()+"/short" || stream.Protocol() == s.mailProtocol()+"/short"
	ingress, lock := s.parcelIngress, &s.parcelReceiveMu
	if short {
		ingress, lock = s.shortIngress, &s.shortReceiveMu
	}
	s.mu.Lock()
	if s.closed || len(ingress) >= 4 || ingress[id] {
		s.mu.Unlock()
		_ = stream.Reset()
		return
	}
	ingress[id] = true
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(ingress, id)
		s.mu.Unlock()
	}()
	stop := context.AfterFunc(s.ctx, func() { _ = stream.Reset() })
	defer stop()
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(12 * time.Second))
	// Read the fixed header and check the confirmed charge before allocating.
	var head [68]byte
	if _, e := io.ReadFull(stream, head[:]); e != nil {
		_ = stream.Reset()
		return
	}
	txID := string(head[:64])
	size := uint64(binary.BigEndian.Uint32(head[64:]))
	tx, ok := s.Ledger.ConfirmedTransaction(txID)
	deposit := stream.Protocol() == s.mailProtocol() || stream.Protocol() == s.mailProtocol()+"/short"
	if !ok || tx.Kind != ledger.PrivateDelivery || (!deposit && tx.To != s.wallet.Address()) || tx.DeliveryBytes != size || size == 0 || size > policy.MaxParcelWire || (short && size > shortEnvelope) {
		_ = stream.Reset()
		return
	}
	// Admit at most one large receipt per process. The JSON/base64 and
	// authenticated decryption path is bounded, but needs memory headroom.
	if !lock.TryLock() {
		_ = stream.Reset()
		return
	}
	defer lock.Unlock()
	reservation := int(size)*5 + (64 << 10)
	if e := stream.Scope().ReserveMemory(reservation, network.ReservationPriorityAlways); e != nil {
		_ = stream.Reset()
		return
	}
	defer stream.Scope().ReleaseMemory(reservation)
	var contact parcel.Contact
	if deposit {
		authCtx, cancel := context.WithTimeout(s.ctx, 4*time.Second)
		binding, err := s.GetIdentity(authCtx, id.String())
		cancel()
		if err != nil || binding.Address() != tx.Sender() {
			_ = stream.Reset()
			return
		}
		var prefix [2]byte
		if _, err := io.ReadFull(stream, prefix[:]); err != nil {
			_ = stream.Reset()
			return
		}
		n := int(binary.BigEndian.Uint16(prefix[:]))
		if n == 0 || n > parcel.MaxContact {
			_ = stream.Reset()
			return
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(stream, b); err != nil {
			_ = stream.Reset()
			return
		}
		contact, err = parcel.DecodeContact(string(b), GenesisID(s.Ledger.Config()))
		if err != nil || s.validContact(contact) != nil || wallet.AddressFromPublicKey(contact.PublicKey) != tx.To {
			_ = stream.Reset()
			return
		}
	}
	raw := make([]byte, int(size))
	hardDeadline := time.Now().Add(parcelTimeout)
	if short {
		hardDeadline = time.Now().Add(30 * time.Second)
	}
	for offset := 0; offset < len(raw); {
		deadline := time.Now().Add(90 * time.Second)
		if deadline.After(hardDeadline) {
			deadline = hardDeadline
		}
		_ = stream.SetReadDeadline(deadline)
		end := min(offset+(256<<10), len(raw))
		if _, err := io.ReadFull(stream, raw[offset:end]); err != nil {
			_ = stream.Reset()
			return
		}
		offset = end
	}
	_ = stream.SetWriteDeadline(hardDeadline)
	var e error
	if deposit {
		e = s.acceptCustody(txID, raw, contact)
	} else {
		e = s.acceptParcel(txID, raw)
	}
	if e != nil {
		_ = stream.Reset()
		return
	}
	_, _ = stream.Write([]byte{1})
}
func (s *Service) acceptParcel(id string, raw []byte) error {
	if s.LedgerPath == "" || !canonicalID(id) {
		return errors.New("inbox unavailable")
	}
	tx, e := VerifyDelivery(s.Ledger, id, raw)
	if e != nil || tx.To != s.wallet.Address() {
		return errors.New("invalid recipient or payment")
	}
	key, e := s.parcelKey()
	if e != nil {
		return e
	}
	plain, e := parcel.Open(raw, GenesisID(s.Ledger.Config()), s.wallet.PublicKey(), key)
	if e != nil {
		return e
	}
	clear(plain.File)
	// Serialize persistence and enforce a count quota; peer-controlled paths are
	// never accepted. A repeated delivery of exactly the same paid bytes is safe.
	s.parcelMu.Lock()
	defer s.parcelMu.Unlock()
	dir := s.inboxPath()
	if e = localfs.PrivateDir(dir); e != nil {
		return e
	}
	if err := s.checkParcelAvailable(id); err != nil {
		// A lost delivery acknowledgement may be retried after local deletion.
		if errors.Is(err, errDeletedInboxParcel) {
			return nil
		}
		return err
	}
	path := filepath.Join(dir, id+".parcel")
	if old, err := localfs.Read(path, int64(policy.MaxParcelWire)); err == nil {
		if bytes.Equal(old, raw) {
			return nil
		}
		return errors.New("inbox identity conflict")
	} else if !os.IsNotExist(err) {
		return err
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	if len(entries) >= maxInbox {
		return errors.New("inbox quota reached")
	}
	return localfs.AtomicWrite(path, raw)
}
func (s *Service) Deliver(ctx context.Context, c parcel.Contact, id string, raw []byte) error {
	if e := c.Verify(GenesisID(s.Ledger.Config())); e != nil {
		return e
	}
	tx, e := VerifyDelivery(s.Ledger, id, raw)
	if e != nil {
		return e
	}
	if tx.Sender() != s.wallet.Address() || tx.To != wallet.AddressFromPublicKey(c.PublicKey) {
		return errors.New("delivery contact does not match payment")
	}
	return s.forwardParcel(ctx, c, id, raw)
}
func (s *Service) forwardParcel(ctx context.Context, c parcel.Contact, id string, raw []byte) error {
	var e error
	if c.PeerID == s.Node.ID() {
		return s.acceptParcel(id, raw)
	}
	if e = s.Node.Remember([]p2p.Replica{{PeerID: c.PeerID, Addresses: c.Addresses}}); e != nil {
		return e
	}
	routing, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if e = s.Node.ResolvePeer(routing, c.PeerID); e != nil {
		return e
	}
	binding, e := s.GetIdentity(routing, c.PeerID)
	if e != nil || !bytes.Equal(binding.PublicKey, c.PublicKey) {
		return errors.New("recipient is offline or peer identity differs from contact")
	}
	pid, e := peer.Decode(c.PeerID)
	if e != nil {
		return e
	}
	return s.sendEnvelope(ctx, pid, s.parcelProtocol(), id, raw, nil)
}
func (s *Service) sendEnvelope(ctx context.Context, pid peer.ID, proto protocol.ID, id string, raw []byte, metadata []byte) error {
	ctx, cancel := context.WithTimeout(ctx, parcelTimeout)
	defer cancel()
	protocols := []protocol.ID{proto}
	if len(raw) <= shortEnvelope {
		protocols = []protocol.ID{proto + "/short", proto}
	}
	st, e := s.Node.OpenStream(ctx, pid, protocols...)
	if e != nil {
		return e
	}
	defer st.Close()
	stop := context.AfterFunc(ctx, func() { _ = st.Reset() })
	defer stop()
	if d, ok := ctx.Deadline(); ok {
		_ = st.SetDeadline(d)
	}
	var head [68]byte
	copy(head[:64], id)
	binary.BigEndian.PutUint32(head[64:], uint32(len(raw)))
	if _, e = io.Copy(st, bytes.NewReader(head[:])); e != nil {
		return e
	}
	if len(metadata) > 0 {
		if _, e = io.Copy(st, bytes.NewReader(metadata)); e != nil {
			return e
		}
	}
	if len(raw) > shortEnvelope {
		e = s.Node.WriteAttachment(ctx, st, raw)
	} else {
		done := s.Node.BeginMessage()
		_, e = io.Copy(st, bytes.NewReader(raw))
		done()
	}
	if e != nil {
		return e
	}
	var ack [1]byte
	if _, e = io.ReadFull(st, ack[:]); e != nil || ack[0] != 1 {
		return errors.New("recipient did not confirm delivery; retry the same paid parcel after synchronization")
	}
	return nil
}

type InboxItem struct {
	ID     string `json:"id"`
	Sender string `json:"sender"`
}

func (s *Service) Inbox() ([]InboxItem, error) {
	if s.LedgerPath == "" {
		return nil, errors.New("inbox unavailable")
	}
	s.parcelMu.Lock()
	defer s.parcelMu.Unlock()
	entries, e := os.ReadDir(s.inboxPath())
	if os.IsNotExist(e) {
		return []InboxItem{}, nil
	}
	if e != nil {
		return nil, e
	}
	out := []InboxItem{}
	for _, f := range entries {
		n := f.Name()
		if len(n) != 71 || n[64:] != ".parcel" || !canonicalID(n[:64]) {
			continue
		}
		if err := s.checkParcelAvailable(n[:64]); err != nil {
			if errors.Is(err, errRecalledParcel) || errors.Is(err, errDeletedInboxParcel) {
				continue
			}
			return nil, err
		}
		tx, ok := s.Ledger.ConfirmedTransaction(n[:64])
		if ok && tx.To == s.wallet.Address() && tx.Kind == ledger.PrivateDelivery {
			out = append(out, InboxItem{n[:64], tx.Sender()})
		}
	}
	return out, nil
}
func (s *Service) ReadParcel(id string) (parcel.Payload, error) {
	if s.LedgerPath == "" {
		return parcel.Payload{}, errors.New("inbox unavailable")
	}
	if !canonicalID(id) {
		return parcel.Payload{}, errors.New("invalid parcel id")
	}
	s.parcelMu.Lock()
	defer s.parcelMu.Unlock()
	if err := s.checkParcelAvailable(id); err != nil {
		return parcel.Payload{}, err
	}
	raw, e := localfs.Read(filepath.Join(s.inboxPath(), id+".parcel"), int64(policy.MaxParcelWire))
	if e != nil {
		return parcel.Payload{}, e
	}
	tx, e := VerifyDelivery(s.Ledger, id, raw)
	if e != nil || tx.To != s.wallet.Address() {
		return parcel.Payload{}, errors.New("invalid paid parcel")
	}
	k, e := s.parcelKey()
	if e != nil {
		return parcel.Payload{}, e
	}
	return parcel.Open(raw, GenesisID(s.Ledger.Config()), s.wallet.PublicKey(), k)
}
