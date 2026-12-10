package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/filecrypto"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/storage"
)

type storageCandidate struct {
	peerID, address string
	slots           uint64
}

func (s *Service) uploadStage(id string) string { return filepath.Join(s.dir, "staged-uploads", id) }

// uploadAutomatically is entered with s.op held. Plan all shards on one
// bounded random pool. Stage ciphertext on the client before the authority
// accepts a funded lease, so a host can verify an exact authorized hash.
func (s *Service) uploadAutomatically(token string) (FileSummary, error) {
	if !s.cfg.Network.Ledger.IsLab() {
		return FileSummary{}, errors.New("automatic admission is only enabled in this isolated laboratory")
	}
	s.mu.Lock()
	q, ok := s.quotes[token]
	delete(s.quotes, token)
	s.mu.Unlock()
	if !ok || time.Since(q.created) > 15*time.Minute || q.Size < 0 || q.Size > MaxUploadBytes {
		return FileSummary{}, errors.New("upload quote expired; choose the file again")
	}
	ctx, cancel := context.WithTimeout(s.ctx, s.storageTransferTimeout(q.Size))
	defer cancel()
	ctx = s.withFileTransport(ctx)
	started := time.Now()
	if err := s.syncBeforeUpload(ctx); err != nil {
		return FileSummary{}, err
	}
	syncAt := time.Now()
	price, err := s.ledger.StoragePriceForTerm(uint64(q.Size), q.UntilDeleted)
	if err == nil && ledger.FormatAmount(price) != q.Price {
		return FileSummary{}, errors.New("storage price changed; choose the file again for a new quote")
	}
	if err != nil {
		return FileSummary{}, err
	}
	if s.ledger.Balance(s.wallet.Address()) < price {
		return FileSummary{}, errors.New("insufficient confirmed IBR")
	}
	count := max(1, int((q.Size+int64(filecrypto.PlainChunkSize)-1)/int64(filecrypto.PlainChunkSize)))
	candidates, plan, err := s.planUploadHosts(ctx, count, s.uploadDiscoveryWait())
	if err != nil {
		return FileSummary{}, err
	}
	puzzle := s.usePuzzle()
	recoveryHosts := 0
	if puzzle && len(candidates) >= 3 {
		slots := make([]uint64, len(candidates))
		for i, c := range candidates {
			slots[i] = c.slots
		}
		coded, n, e := policy.RecoveryPlan(q.Size, filecrypto.PlainChunkSize, slots)
		if e != nil {
			return FileSummary{}, e
		}
		if n != 0 {
			plan = coded
			recoveryHosts = n
		}
	}
	// Split small documents sufficiently for later independent holders. If
	// the initial hosts lack room for extra slots, retain the viable plan.
	spread := puzzle && s.cfg.Network.Ledger.HourlyPayouts() && s.cfg.Network.Ledger.IsCommittee()
	if spread && recoveryHosts == 0 && len(plan) < policy.MaxUploadHosts && len(candidates) <= 2 {
		available := make([]uint64, len(candidates))
		for i, c := range candidates {
			available[i] = c.slots
		}
		if expanded, e := policy.PlanPuzzle(min(policy.MaxUploadHosts, max(1, int(q.Size))), available); e == nil {
			plan = expanded
		}
	}
	if puzzle && recoveryHosts == 0 && int64(len(plan)) > max(1, q.Size) {
		// A one-byte input has only one non-empty plaintext record.
		// Keep an authenticated empty record for a zero-byte document.
		plan = plan[:max(1, q.Size)]
	}
	preflight := elapsedUpload(started)
	staging := time.Now()
	input, err := os.Open(q.path)
	if err != nil {
		return FileSummary{}, err
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil {
		return FileSummary{}, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(q.info, info) || info.Size() != q.Size || !info.ModTime().Equal(q.info.ModTime()) {
		return FileSummary{}, errors.New("file changed after quote")
	}
	leaseID, err := randomID(32)
	if err != nil {
		return FileSummary{}, err
	}
	stage := s.uploadStage(leaseID)
	if err = localfs.PrivateDir(filepath.Dir(stage)); err != nil {
		return FileSummary{}, err
	}
	if err = os.Mkdir(stage, 0700); err != nil {
		return FileSummary{}, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(stage)
		}
	}()
	seed := s.wallet.Seed()
	defer clear(seed)
	m, assignments, placements, err := s.prepareCiphertext(ctx, seed, q, io.LimitReader(input, q.Size+1), stage, candidates, plan, puzzle, recoveryHosts)
	if err != nil {
		return FileSummary{}, err
	}
	after, err := input.Stat()
	if err != nil {
		return FileSummary{}, err
	}
	if m.Size != q.Size || after.Size() != q.Size || !after.ModTime().Equal(info.ModTime()) || len(placements) != len(plan) {
		return FileSummary{}, errors.New("file changed while encrypting")
	}
	sealed, err := filecrypto.SealManifest(seed, m)
	if err != nil {
		return FileSummary{}, err
	}
	slot := s.currentSlot(time.Now())
	l := rewards.Lease{AutoRepair: !puzzle && !s.cfg.Network.Ledger.IsCommittee(), ID: leaseID, ChainID: s.cfg.Network.Ledger.ChainID, LogicalBytes: uint64(q.Size), StartSlot: slot, UntilDeleted: q.UntilDeleted, EndSlot: s.cfg.Network.Ledger.LeaseEndForTerm(slot, q.UntilDeleted), Assignments: assignments}
	l.RecoveryHosts = m.RecoveryHosts
	if spread {
		l.SpreadRoute = p2p.FileRoute(ctx)
		if l.SpreadBuckets() == 0 {
			l.SpreadRoute = ""
		}
	}
	if err = l.Sign(s.cfg.Network.Ledger, s.wallet); err != nil {
		return FileSummary{}, err
	}
	if l.ID != leaseID {
		finalStage := s.uploadStage(l.ID)
		if err = os.Rename(stage, finalStage); err != nil {
			return FileSummary{}, err
		}
		stage = finalStage
	}
	unlock := s.lockFileWork(m.ID)
	defer unlock()
	f := fileRecord{ID: m.ID, Name: m.Name, Size: m.Size, Price: ledger.FormatAmount(price), Created: time.Now().UTC().Format("2006-01-02T15:04:05.000Z07:00"), Status: "Upload pending · encrypted locally, queued for approval", Manifest: sealed, Placements: placements, Lease: l, QueuedUpload: true, Puzzle: puzzle, KeepEncrypted: puzzle && recoveryHosts == 0, FileMode: p2p.FileRoute(ctx)}
	s.spend.Lock()
	err = s.reserveApproval(price)
	if err == nil {
		err = s.storeRecord(f)
	}
	s.spend.Unlock()
	if err != nil {
		return FileSummary{}, err
	}
	keep = true
	s.log(fmt.Sprintf("Upload %.8s · sync and host selection %s · encryption and staging %s · %d bytes in %d fragment copies.", f.ID, preflight, elapsedUpload(staging), uploadWireBytes(l), len(assignments)))
	transferCtx, stop := context.WithTimeout(s.ctx, s.storageTransferTimeout(uploadWireBytes(l)))
	defer stop()
	if _, err = s.resumeUploadAfterSync(transferCtx, &f, syncAt); err != nil {
		if f.NeedsQuote {
			return FileSummary{}, err
		}
		return FileSummary{}, fmt.Errorf("encrypted upload saved in My Files. The app will retry automatically: %w", err)
	}
	return FileSummary{f.Lease.UntilDeleted, f.ID, f.Name, f.Size, f.Price, f.Created, f.Status}, nil
}

// Resume uses the original signed payment and exact staged ciphertext. No
// new nonce or fee is signed by a retry. Staged files are removed only after
// all selected holders acknowledge their committed shards.
func (s *Service) resumeAutomaticUpload(ctx context.Context, f *fileRecord) error {
	return s.sendApprovedUpload(ctx, f, false)
}

func (s *Service) sendApprovedUpload(ctx context.Context, f *fileRecord, synced bool) error {
	if f.PendingUpload == nil {
		return errors.New("no pending upload")
	}
	if !storage.ValidHash(f.Lease.ID) || f.Lease.Owner() != s.wallet.Address() {
		return errors.New("invalid staged lease")
	}
	tx := *f.PendingUpload
	if err := f.Lease.Verify(s.cfg.Network.Ledger); err != nil {
		return err
	}
	if err := tx.Verify(s.cfg.Network.Ledger); err != nil {
		return err
	}
	if !tx.MatchesStorageTerms(s.cfg.Network.Ledger, f.Lease.LogicalBytes, f.Lease.UntilDeleted) || tx.ContractID != f.Lease.ID || tx.Sender() != s.wallet.Address() || tx.ID() != f.PaymentID {
		return errors.New("invalid staged payment")
	}
	if f.Lease.EndSlot <= s.currentSlot(time.Now()) {
		return errors.New("pending lease expired; preserve the staging backup; start a fresh test upload")
	}
	authority := s.cfg.Network.AuthorityPeerID
	if !synced {
		if _, err := s.rpc.Sync(ctx, authority); err != nil {
			return err
		}
	}
	nonce := s.ledger.Nonce(s.wallet.Address())
	if _, paid := s.ledger.ConfirmedTransaction(tx.ID()); !paid {
		if tx.Nonce <= nonce {
			// Another wallet instance may have used this nonce. Never replace
			// the signed approval with a new payment automatically.
			f.PendingUpload = nil
			f.NeedsQuote = true
			f.UploadedShards = 0
			f.ReceiptMasks = nil
			f.Status = "Payment conflict · review the wallet before uploading again"
			if err := s.storeRecord(*f); err != nil {
				return err
			}
			return errors.New("the pending storage nonce was used by another transaction")
		}
		register := time.Now()
		if _, err := s.rpc.Register(ctx, authority, f.Lease, tx); err != nil {
			if err.Error() == ledger.StoragePriceChanged {
				// The coordinator rejected the exact signed payment. Never
				// silently sign a higher fee or leave later uploads blocked.
				f.PendingUpload = nil
				f.NeedsQuote = true
				f.UploadedShards = 0
				f.ReceiptMasks = nil
				f.Status = "Storage price changed · select file for a new quote"
				if saveErr := s.storeRecord(*f); saveErr != nil {
					return saveErr
				}
				_ = os.RemoveAll(s.uploadStage(f.Lease.ID))
			}
			return err
		}
		registrationTime := elapsedUpload(register)
		sending := time.Now()
		if f.UploadedShards != len(f.Placements) || !validReceiptMasks(*f) {
			if err := s.sendStagedShards(ctx, f); err != nil {
				return err
			}
		}
		if f.ReceiptsAt == 0 {
			f.ReceiptsAt = time.Now().UnixMilli()
		}
		f.ReceiptPayment = &tx
		s.log(fmt.Sprintf("Upload %.8s · registration %s · transfer and storage receipts %s · waiting for block confirmation.", f.ID, registrationTime, elapsedUpload(sending)))
	}
	// Confirmation requires proofs for all paid placements. If the process
	// exited after the final receipt, no retransmission or new fee is needed.
	f.PendingUpload = nil
	f.UploadedShards = 0
	f.ReceiptMasks = nil
	f.Status = "Stored · awaiting block confirmation"
	if err := s.storeRecord(*f); err != nil {
		return err
	}
	s.releaseUploadedStage(f)
	if f.ReceiptPayment == nil {
		s.log(fmt.Sprintf("Upload %.8s · storage payment already confirmed. No data resent.", f.ID))
	}
	return nil
}
