package app

import (
	"context"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/chainnet"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/storage"
)

type purgeTarget struct {
	Peer string `json:"peer"`
	Hash string `json:"hash"`
}

// The deletion queue keeps the contract and its custody information. It does
// not keep the decryption salt, filename, authenticated manifest or staging.
type fileDeletion struct {
	Revoked      bool          `json:"revoked"`
	Unavailable  bool          `json:"unavailable,omitempty"`
	Unattributed int           `json:"unattributed,omitempty"`
	Remaining    []purgeTarget `json:"remaining,omitempty"`
}

func (d fileDeletion) valid() bool {
	if d.Unattributed < 0 || d.Unattributed > maxCatalogBytes || (!d.Revoked && len(d.Remaining) > 0) {
		return false
	}
	for _, t := range d.Remaining {
		if t.Peer == "" || !storage.ValidHash(t.Hash) {
			return false
		}
	}
	return true
}

func (d fileDeletion) status() string {
	switch {
	case d.Unavailable:
		return "Deletion pending · local recovery data removed; historic custody unavailable"
	case !d.Revoked:
		return "Deletion pending · awaiting network confirmation (automatic retry)"
	case len(d.Remaining) > 0:
		return fmt.Sprintf("Deletion pending · %d replica acknowledgements outstanding", len(d.Remaining))
	case d.Unattributed > 0:
		return fmt.Sprintf("Deletion pending · %d legacy replica claims could not be verified", d.Unattributed)
	default:
		return "Deletion pending · finishing local cleanup"
	}
}

func (s *Service) hasLocalDeletion(id string) (bool, error) {
	_, err := os.Lstat(filepath.Join(s.dir, "deleted-file-ids", id))
	if os.IsNotExist(err) {
		return false, nil
	}
	return err == nil, err
}

// The same document may have an upload, retry, or deletion in progress.
func (s *Service) lockFileWork(id string) func() {
	lock := &s.fileWork[crc32.ChecksumIEEE([]byte(id))%uint32(len(s.fileWork))]
	lock.Lock()
	return lock.Unlock
}

func (s *Service) DeleteFile(id string) (string, error) {
	s.op.RLock()
	defer s.op.RUnlock()
	s.mu.Lock()
	cancelUpload := s.activeUploads[id]
	s.mu.Unlock()
	if cancelUpload != nil {
		cancelUpload()
	}
	unlock := s.lockFileWork(id)
	defer unlock()
	if err := s.assertRunning(); err != nil {
		return "", err
	}
	s.mu.Lock()
	f, ok := s.files[id]
	s.mu.Unlock()
	if !ok {
		return "", errors.New("file not found")
	}
	if f.Lease.Owner() != s.wallet.Address() || f.Lease.Verify(s.cfg.Network.Ledger) != nil {
		return "", errors.New("invalid owner or signed lease")
	}
	if f.Deletion == nil {
		f = fileRecord{ID: f.ID, Name: "Deleted document", Created: f.Created, Lease: f.Lease, Price: f.Price, PaymentNonce: f.PaymentNonce, Deletion: &fileDeletion{Revoked: f.QueuedUpload && !f.ReservedUpload}}
		if err := s.storeRecord(f); err != nil {
			return "", err
		}
	}
	ctx, cancel := context.WithTimeout(s.ctx, 8*time.Second)
	defer cancel()
	return s.continueFileDeletion(ctx, f)
}

// Keep cleanup independent of synchronization, proof rounds, and transfers.
// A disconnected holder must not delay wallet use or stop other files from
// completing. The encrypted catalog survives app shutdown between attempts.
func (s *Service) resumeFileDeletions(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		s.retryFileDeletion(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Service) retryFileDeletion(ctx context.Context) {
	if !s.op.TryRLock() {
		return
	}
	defer s.op.RUnlock()
	// Cycle through IDs so each document gets a bounded attempt.
	s.mu.Lock()
	var selected, first string
	for id, f := range s.files {
		d := f.Deletion
		if d == nil || (d.Revoked && len(d.Remaining) == 0 && d.Unattributed > 0) {
			continue
		}
		if first == "" || id < first {
			first = id
		}
		if id > s.lastDeletionAttempt && (selected == "" || id < selected) {
			selected = id
		}
	}
	if selected == "" {
		selected = first
	}
	s.lastDeletionAttempt = selected
	s.mu.Unlock()
	if selected == "" {
		return
	}
	lock := &s.fileWork[crc32.ChecksumIEEE([]byte(selected))%uint32(len(s.fileWork))]
	if !lock.TryLock() {
		return
	}
	defer lock.Unlock()
	// Re-read under the same per-document lock as a manual deletion. Otherwise
	// a stale retry could reinsert a catalog entry after the final receipt.
	s.mu.Lock()
	f, found := s.files[selected]
	s.mu.Unlock()
	if !found || f.Deletion == nil {
		return
	}
	attempt, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := s.continueFileDeletion(attempt, f); err != nil && ctx.Err() == nil {
		s.log("Storage deletion needs retry: " + err.Error())
	}
}

func (s *Service) continueFileDeletion(ctx context.Context, f fileRecord) (string, error) {
	marker := filepath.Join(s.dir, "deleted-file-ids", f.ID)
	if err := localfs.PrivateDir(filepath.Dir(marker)); err != nil {
		return "", err
	}
	marked, err := s.hasLocalDeletion(f.ID)
	if err != nil {
		return "", err
	}
	if !marked {
		if err := localfs.AtomicWrite(marker, []byte("deleted\n")); err != nil {
			return "", err
		}
	}
	if err := os.RemoveAll(s.uploadStage(f.Lease.ID)); err != nil {
		return "", err
	}

	// Work on private copies so the status reader never races the network loop.
	prior := f.Deletion
	d := *prior
	d.Remaining = slices.Clone(d.Remaining)
	f.Deletion = &d
	if !d.Revoked {
		places, err := s.rpc.RevokeStorage(ctx, s.cfg.Network.AuthorityPeerID, f.Lease)
		if errors.Is(err, rewards.ErrUnknownStorageLease) {
			if d.Unavailable {
				return d.status(), nil
			}
			d.Unavailable = true
			if err := s.storeRecord(f); err != nil {
				return "", err
			}
			return d.status(), nil
		}
		if err != nil {
			return d.status(), nil
		}
		d.Revoked = true
		d.Unavailable = false
		seen := map[purgeTarget]bool{}
		for _, a := range places {
			target := purgeTarget{Peer: a.PeerID, Hash: a.Hash}
			if !storage.ValidHash(a.Hash) || a.PeerID == "" {
				return "", errors.New("invalid custody history from validator")
			}
			if !seen[target] {
				d.Remaining = append(d.Remaining, target)
				seen[target] = true
			}
		}
		sort.Slice(d.Remaining, func(i, j int) bool { return d.Remaining[i].Peer < d.Remaining[j].Peer })
		// Make revocation durable before contacting the first holder. When a
		// purge succeeds but the app exits before the final local save, retry
		// the idempotent purge directly without re-requesting custody history.
		checkpoint := f
		snapshot := d
		snapshot.Remaining = slices.Clone(d.Remaining)
		checkpoint.Deletion = &snapshot
		if err := s.storeRecord(checkpoint); err != nil {
			return "", err
		}
		prior = &snapshot
	}

	// Put failed batches behind untried work. Retrying an acknowledged
	// release after interruption cannot remove any other lease's reference.
	budget := len(d.Remaining)
	for budget > 0 && ctx.Err() == nil {
		n := 1
		for n < budget && n < chainnet.MaxPurgeBatch && d.Remaining[n].Peer == d.Remaining[0].Peer {
			n++
		}
		batch := d.Remaining[:n]
		hashes := make([]string, n)
		for i, target := range batch {
			hashes[i] = target.Hash
		}
		unattributed, err := s.rpc.PurgeStorage(ctx, batch[0].Peer, f.Lease.ID, hashes)
		d.Remaining = d.Remaining[n:]
		if err != nil {
			d.Remaining = append(d.Remaining, batch...)
		} else {
			d.Unattributed += len(unattributed)
		}
		budget -= n
	}
	if len(d.Remaining) > 0 || d.Unattributed > 0 {
		if d.Revoked != prior.Revoked || d.Unattributed != prior.Unattributed || !slices.Equal(d.Remaining, prior.Remaining) {
			if err := s.storeRecord(f); err != nil {
				return "", err
			}
		}
		return d.status(), nil
	}
	s.mu.Lock()
	old := s.files[f.ID]
	delete(s.files, f.ID)
	err = s.saveCatalogLocked()
	if err != nil {
		s.files[f.ID] = old
	}
	s.mu.Unlock()
	if err != nil {
		return "", err
	}
	return "Deleted from My Files. All known storage replicas acknowledged release.", nil
}
