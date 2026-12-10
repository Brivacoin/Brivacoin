package chainnet

import (
	"context"
	"errors"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/rewards"
)

// ReserveUpload never submits a ledger transaction. Holders still check each
// exact assignment against a quorum before accepting any encrypted bytes.
func (s *Service) ReserveUpload(ctx context.Context, l rewards.Lease, price ledger.Amount) error {
	if !s.UploadReservationsEnabled() || l.Owner() != s.wallet.Address() || l.Verify(s.Ledger.Config()) != nil {
		return errors.New("upload reservation requires the active preview committee and lease owner")
	}
	r := rewards.SignUploadReservation(s.wallet, l.ID, price, s.committeeClock())
	return s.storageQuorum(ctx, request{Method: "reserve-upload", Lease: &l, Reservation: &r}, l.ID)
}

func (s *Service) CheckUploadProofs(ctx context.Context, id string) error {
	if !s.UploadReservationsEnabled() || !canonicalID(id) {
		return errors.New("invalid upload proof request")
	}
	return s.storageQuorum(ctx, request{Method: "upload-ready", RepairLeaseID: id}, id)
}
