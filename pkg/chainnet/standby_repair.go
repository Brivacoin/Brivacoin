package chainnet

import (
	"context"
	"errors"
)

// Only a local voter pulling a replica can take this path. Each approving
// voter checks both local wallet and seat bindings to the authenticated host.
func (s *Service) authorizeLocalStandby(ctx context.Context, leaseID, hash string, size uint32) error {
	if s.committeeVoter() == nil || s.Engine == nil {
		return errors.New("local standby unavailable")
	}
	seat, holder := s.bindIdentity(s.committeeSigner), s.localIdentity()
	req := request{Method: "authorize-upload", Organizer: &seat, RepairIdentity: &holder, Upload: &UploadAdmission{Owner: holder.Address(), LeaseID: leaseID, Hash: hash, Size: size}}
	return s.storageQuorum(ctx, req, leaseID)
}

func (s *Service) authorizeStandbyUpload(req request, host string) response {
	cfg := s.Ledger.Config()
	a := req.Upload
	reject := response{Error: "standby admission rejected"}
	if s.Engine == nil || s.committeeVoter() == nil || a == nil || req.Organizer == nil || req.RepairIdentity == nil || !req.Organizer.Verify(host, GenesisID(cfg)) || !req.RepairIdentity.Verify(host, GenesisID(cfg)) || req.RepairIdentity.Address() != a.Owner {
		return reject
	}
	if _, ok := cfg.CommitteeIndex(req.Organizer.PublicKey); !ok {
		return reject
	}
	if err := s.Engine.AuthorizeStandby(host, a.Owner, a.LeaseID, a.Hash, a.Size); err != nil {
		return reject
	}
	return response{Accepted: a.LeaseID}
}
