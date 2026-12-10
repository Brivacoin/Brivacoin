package chainnet

import (
	"brivacoin.local/ibr/pkg/storage"
	"brivacoin.local/ibr/pkg/wallet"
	"context"
	"errors"
)

type UploadAdmission struct {
	Owner   string `json:"owner"`
	LeaseID string `json:"lease_id"`
	Hash    string `json:"hash"`
	Size    uint32 `json:"size"`
}

func (s *Service) authorizeUpload(req request, authenticatedHost string) response {
	if req.Organizer != nil {
		return s.authorizeStandbyUpload(req, authenticatedHost)
	}
	a := req.Upload
	if !s.authorityEngine() || a == nil || !canonicalID(a.LeaseID) || !canonicalID(a.Hash) || !wallet.ValidateAddress(a.Owner) || a.Size == 0 || a.Size > storage.ShardSize {
		return response{Error: "invalid storage admission request"}
	}
	if err := s.Engine.AuthorizeUpload(a.Owner, authenticatedHost, a.LeaseID, a.Hash, a.Size); err != nil {
		return response{Error: "storage admission rejected"}
	}
	return response{Accepted: a.LeaseID}
}

// EnableAutomaticUploads is intentionally limited to isolated Fast Lab. Only
// exact registered shards belonging to a funded lease can enter the vault.
func (s *Service) EnableAutomaticUploads(authority string) {
	s.mu.Lock()
	s.storageAuthority = authority
	s.mu.Unlock()
	if !s.Ledger.Config().IsLab() {
		return
	}
	// Authorizations use the ledger RPC budget, independently of the number
	// of payloads in transit. Keep capacity for blocks and votes.
	admissions := admissionQueue{waiting: make(map[admissionKey]*admissionGroup), permits: make(chan struct{}, 2)}
	s.Node.SetUploadAuthorizer(func(ctx context.Context, uploader, leaseID, hash string, size uint32) error {
		if s.Ledger.Config().IsCommittee() {
			if uploader == s.Node.ID() {
				if job, ok := ctx.Value(spreadContext{}).(SpreadJob); ok && job.ID == leaseID {
					return s.admitSpread(ctx, job, leaseID, hash, size)
				}
				return s.authorizeLocalStandby(ctx, leaseID, hash, size)
			}
			return admissions.admit(ctx, s, admissionKey{uploader, leaseID}, admissionItem{hash, size})
		}
		// A single-authority host can receive four payloads in parallel, but
		// its identity and lease checks share a three-RPC per-peer budget.
		// Bound only admission, leaving the third RPC free for ledger work.
		select {
		case admissions.permits <- struct{}{}:
			defer func() { <-admissions.permits }()
		case <-ctx.Done():
			return ctx.Err()
		case <-s.ctx.Done():
			return s.ctx.Err()
		}
		i, err := s.GetIdentity(ctx, uploader)
		if err != nil {
			return err
		}
		if err = s.verifyAuthority(ctx, authority); err != nil {
			return err
		}
		r, err := s.call(ctx, authority, request{Method: "authorize-upload", Upload: &UploadAdmission{Owner: i.Address(), LeaseID: leaseID, Hash: hash, Size: size}})
		if err != nil {
			return err
		}
		if r.Accepted != leaseID {
			return errors.New("invalid storage admission reply")
		}
		return nil
	})
}
func (s *Service) FreeSlots(ctx context.Context, remote string) (uint64, error) {
	r, err := s.call(ctx, remote, request{Method: "capacity"})
	if err != nil {
		return 0, err
	}
	if r.FreeSlots > uint64(storage.MaxCapacity/storage.ShardSize) {
		return 0, errors.New("invalid advertised capacity")
	}
	return r.FreeSlots, nil
}

// Reduce setup round trips on high latency links. Only concurrent reads from
// the same authenticated uploader for the same lease share work. Every group
// requires a fresh quorum for all its shards. No lookup is cached.
type uploadLookup struct {
	owner   string
	members []member
}

func (s *Service) lookupUpload(ctx context.Context, uploader, leaseID string) (uploadLookup, error) {
	if err := ctx.Err(); err != nil {
		return uploadLookup{}, err
	}
	result, err, _ := s.admissionLookups.Do(uploader+"/"+leaseID, func() (any, error) {
		probe, cancel := context.WithCancel(ctx)
		defer cancel()
		roster := make(chan []member, 1)
		go func() { roster <- s.committeeMembers(probe) }()
		identity, err := s.GetIdentity(probe, uploader)
		if err != nil {
			cancel()
			<-roster
			return nil, err
		}
		return uploadLookup{owner: identity.Address(), members: <-roster}, nil
	})
	if err != nil {
		return uploadLookup{}, err
	}
	if err := ctx.Err(); err != nil {
		return uploadLookup{}, err
	}
	return result.(uploadLookup), nil
}
