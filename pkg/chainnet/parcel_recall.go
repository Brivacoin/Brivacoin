package chainnet

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/parcel"
	"brivacoin.local/ibr/pkg/wallet"
)

var errRecalledParcel = errors.New("the sender has recalled this parcel")

var errDeletedInboxParcel = errors.New("this message was deleted from the local inbox")

func (s *Service) deletedInboxMarker(id string) string {
	return filepath.Join(filepath.Dir(s.LedgerPath), "parcel-inbox-deleted", id)
}

// DeleteInboxParcel is local-only. A marker prevents a retried, already paid
// delivery from recreating the message after the user deletes their copy.
func (s *Service) DeleteInboxParcel(id string) error {
	if s.LedgerPath == "" || !canonicalID(id) {
		return errors.New("invalid inbox message")
	}
	s.parcelMu.Lock()
	defer s.parcelMu.Unlock()
	if err := s.checkParcelAvailable(id); err != nil {
		if errors.Is(err, errDeletedInboxParcel) || errors.Is(err, errRecalledParcel) {
			return nil
		}
		return err
	}
	if _, err := os.Lstat(filepath.Join(s.inboxPath(), id+".parcel")); err != nil {
		return err
	}
	if err := localfs.AtomicWrite(s.deletedInboxMarker(id), nil); err != nil {
		return err
	}
	return s.removeInboxCopy(id)
}

type parcelRecallRequest struct {
	ID        string `json:"id"`
	Signature []byte `json:"signature"`
}

func recallBytes(domain, genesis, id string) []byte {
	return []byte("IBR/parcel/" + domain + "/v1\x00" + genesis + "\x00" + id)
}

func (s *Service) recallMarker(id string) string {
	return filepath.Join(filepath.Dir(s.LedgerPath), "parcel-recalled", id)
}

// Called with parcelMu held. A crash between writing the tombstone and
// unlinking the envelope must never make the old parcel visible again.
func (s *Service) checkParcelAvailable(id string) error {
	_, err := os.Lstat(s.recallMarker(id))
	reason := errRecalledParcel
	if os.IsNotExist(err) {
		reason = errDeletedInboxParcel
		_, err = os.Lstat(s.deletedInboxMarker(id))
		if os.IsNotExist(err) {
			return nil
		}
	}
	if err != nil {
		return err
	}
	if err := s.removeInboxCopy(id); err != nil {
		return err
	}
	return reason
}

func (s *Service) removeInboxCopy(id string) error {
	err := os.Remove(filepath.Join(s.inboxPath(), id+".parcel"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func (s *Service) acceptRecall(r *parcelRecallRequest) response {
	if s.LedgerPath == "" || r == nil || !canonicalID(r.ID) {
		return response{Error: "invalid recall"}
	}
	tx, ok := s.Ledger.ConfirmedTransaction(r.ID)
	genesis := GenesisID(s.Ledger.Config())
	if !ok || tx.Kind != ledger.PrivateDelivery || tx.To != s.wallet.Address() ||
		!ed25519.Verify(tx.PublicKey, recallBytes("recall", genesis, r.ID), r.Signature) {
		return response{Error: "recall requires the sender signature for this confirmed delivery"}
	}
	s.parcelMu.Lock()
	defer s.parcelMu.Unlock()
	if err := s.checkParcelAvailable(r.ID); !errors.Is(err, errRecalledParcel) {
		if err != nil && !errors.Is(err, errDeletedInboxParcel) {
			return response{Error: "cannot inspect parcel recall"}
		}
		if err := localfs.AtomicWrite(s.recallMarker(r.ID), r.Signature); err != nil {
			return response{Error: "cannot persist parcel recall"}
		}
		if err := s.removeInboxCopy(r.ID); err != nil {
			return response{Error: "cannot remove recalled parcel"}
		}
	}
	return response{RecallAck: s.wallet.Sign(recallBytes("recall-ack", genesis, r.ID))}
}

// RecallParcel authenticates completion with the original recipient wallet.
// A lost acknowledgement can be recovered by replaying the same signed recall.
func (s *Service) RecallParcel(ctx context.Context, contact parcel.Contact, tx ledger.Transaction) error {
	genesis := GenesisID(s.Ledger.Config())
	if err := contact.Verify(genesis); err != nil {
		return err
	}
	if err := tx.Verify(s.Ledger.Config()); err != nil {
		return err
	}
	if tx.Kind != ledger.PrivateDelivery || tx.Sender() != s.wallet.Address() || tx.To != wallet.AddressFromPublicKey(contact.PublicKey) {
		return errors.New("recall payment parties do not match the sender and recipient")
	}
	if contact.PeerID != s.Node.ID() {
		if err := s.Node.Remember([]p2p.Replica{{PeerID: contact.PeerID, Addresses: contact.Addresses}}); err != nil {
			return err
		}
	}
	id := tx.ID()
	r, err := s.call(ctx, contact.PeerID, request{Method: "recall-parcel", ParcelRecall: &parcelRecallRequest{
		ID: id, Signature: s.wallet.Sign(recallBytes("recall", genesis, id)),
	}})
	if err != nil {
		return err
	}
	if !ed25519.Verify(contact.PublicKey, recallBytes("recall-ack", genesis, id), r.RecallAck) {
		return errors.New("recipient did not confirm parcel recall")
	}
	return nil
}
