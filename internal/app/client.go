package app

import (
	"context"
	"encoding/hex"
	"encoding/json"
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
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/repair"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/wallet"
)

// Bounded development coordinator limits are independent of the 2 TiB streaming
// file format. This limit guarantees that even four copies fit one signed lease.
const MaxUploadBytes = int64(policy.MaxUploadBytes)
const maxCatalogBytes = 64 << 20

type fileRecord struct {
	GrantAt         int64               `json:"upload_grant_at,omitempty"`
	FileMode        string              `json:"file_mode,omitempty"`
	ReservedUpload  bool                `json:"reserved_upload,omitempty"`
	KeepEncrypted   bool                `json:"keep_encrypted,omitempty"`
	SavedNanos      int64               `json:"saved_nanos,omitempty"`
	DirectFiles     bool                `json:"direct_files,omitempty"`
	Puzzle          bool                `json:"puzzle,omitempty"`
	ReceiptMasks    []byte              `json:"receipt_masks,omitempty"`
	RepairTarget    *rewards.Assignment `json:"repair_target,omitempty"`
	Deletion        *fileDeletion       `json:"deletion,omitempty"`
	ID              string              `json:"id"`
	Name            string              `json:"name"`
	Size            int64               `json:"size"`
	Price           string              `json:"price"`
	Created         string              `json:"created"`
	Status          string              `json:"status"`
	Manifest        []byte              `json:"manifest"`
	Placements      []repair.Placement  `json:"placements"`
	Lease           rewards.Lease       `json:"lease"`
	PaymentID       string              `json:"payment_id"`
	RevisionPending bool                `json:"revision_pending"`
	PlacementsDirty bool                `json:"placements_dirty"`
	NeedsQuote      bool                `json:"needs_quote,omitempty"`
	QueuedUpload    bool                `json:"queued_upload,omitempty"`
	PaymentNonce    uint64              `json:"payment_nonce,omitempty"`
	PendingUpload   *ledger.Transaction `json:"pending_upload,omitempty"`
	ReceiptPayment  *ledger.Transaction `json:"receipt_payment,omitempty"`
	ReceiptsAt      int64               `json:"receipts_at,omitempty"`
	UploadedShards  int                 `json:"uploaded_shards,omitempty"`
	Bootstrap       bool                `json:"devnet_bootstrap,omitempty"`
}
type catalog struct {
	Version int                   `json:"version"`
	Files   map[string]fileRecord `json:"files"`
}
type Quote struct {
	UntilDeleted bool   `json:"untilDeleted"`
	Token        string `json:"token"`
	Name         string `json:"name"`
	Size         int64  `json:"size"`
	Price        string `json:"price"`
	Balance      string `json:"balance"`
}
type fileQuote struct {
	Quote
	path    string
	info    os.FileInfo
	created time.Time
}
type SendResult struct {
	TxID   string `json:"txid"`
	Status string `json:"status"`
}

func decodeCatalog(data []byte, w *wallet.Wallet) (map[string]fileRecord, error) {
	seed := w.Seed()
	defer clear(seed)
	plain, err := localfs.Open(seed, data, "catalog")
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	var c catalog
	if err = json.Unmarshal(plain, &c); err != nil {
		return nil, err
	}
	if c.Version != 2 || len(c.Files) > 500 {
		return nil, errors.New("invalid catalog version or file count")
	}
	for id, f := range c.Files {
		b, e := hex.DecodeString(id)
		if e != nil || len(b) != 16 || hex.EncodeToString(b) != id || f.ID != id {
			return nil, errors.New("invalid catalog file identity")
		}
		if f.Deletion != nil {
			if f.Lease.Owner() != w.Address() || f.Lease.VerifySignature() != nil || len(f.Manifest) != 0 || f.PendingUpload != nil || !f.Deletion.valid() {
				return nil, errors.New("invalid storage deletion record")
			}
			continue
		}
		m, e := filecrypto.OpenManifest(seed, f.Manifest)
		if e != nil {
			return nil, e
		}
		if m.ID != id || m.Name != f.Name || m.Size != f.Size || len(m.Shards) != len(f.Placements) {
			return nil, errors.New("catalog does not match authenticated manifest")
		}
		if f.FileMode != "" && ((!validFileMode(f.FileMode) && f.FileMode != "direct" && f.FileMode != "auto-direct") || (f.FileMode == "direct") != f.DirectFiles) {
			return nil, errors.New("invalid stored file route")
		}
		if !f.Puzzle && (f.KeepEncrypted || f.Lease.RecoveryHosts > 0) || f.Puzzle != (m.Version == filecrypto.PuzzleVersion) || f.DirectFiles && !f.Puzzle || f.SavedNanos < 0 {
			return nil, errors.New("inconsistent file placement or route")
		}
		if f.Puzzle && !validPuzzlePlacement(&f, m) {
			return nil, errors.New("puzzle map does not match the approved lease")
		}
		if f.ReservedUpload && (!f.QueuedUpload || f.PendingUpload != nil || f.ReceiptPayment != nil || f.PaymentNonce != 0 || f.PaymentID != "") {
			return nil, errors.New("invalid unsigned storage reservation")
		}
		if !validReceiptMasks(f) || f.UploadedShards < 0 || f.UploadedShards > len(f.Placements) || (f.PendingUpload == nil && !f.ReservedUpload && f.UploadedShards != 0) {
			return nil, errors.New("invalid staged upload progress")
		}
		if f.Lease.Owner() != w.Address() || f.Lease.LogicalBytes != uint64(m.Size) {
			return nil, errors.New("catalog lease owner mismatch")
		}
		if e = f.Lease.VerifySignature(); e != nil {
			return nil, e
		}
		for i, p := range f.Placements {
			if p.Hash != m.Shards[i].Hash || p.Copies < 1 || p.Copies > 4 || len(p.Replicas) != p.Copies {
				return nil, errors.New("invalid catalog placement")
			}
		}
	}
	if c.Files == nil {
		c.Files = map[string]fileRecord{}
	}
	return c.Files, nil
}
func loadCatalog(path string, w *wallet.Wallet) (map[string]fileRecord, error) {
	data, err := localfs.Read(path, maxCatalogBytes)
	if os.IsNotExist(err) {
		return map[string]fileRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	return decodeCatalog(data, w)
}
func (s *Service) encodeCatalogLocked() ([]byte, error) {
	plain, err := json.Marshal(catalog{Version: 2, Files: s.files})
	if err != nil {
		return nil, err
	}
	defer clear(plain)
	if len(plain) > maxCatalogBytes-128 {
		return nil, errors.New("development catalog limit reached")
	}
	seed := s.wallet.Seed()
	defer clear(seed)
	return localfs.Seal(seed, plain, "catalog")
}
func (s *Service) saveCatalogLocked() error {
	data, err := s.encodeCatalogLocked()
	if err != nil {
		return err
	}
	return localfs.AtomicWrite(filepath.Join(s.dir, "catalog.enc"), data)
}

func (s *Service) QuotePath(path string) (Quote, error) {
	return s.quoteStorage(path, nil)
}

func (s *Service) QuotePathForTerm(path string, untilDeleted bool) (Quote, error) {
	return s.quoteStorage(path, &untilDeleted)
}

// RequoteStorage replaces only the unapproved quote. The original token is
// invalid once the user has selected the new contract in the review dialog.
func (s *Service) RequoteStorage(token string, untilDeleted bool) (Quote, error) {
	s.op.RLock()
	defer s.op.RUnlock()
	if err := s.assertRunning(); err != nil {
		return Quote{}, err
	}
	s.mu.Lock()
	prior, ok := s.quotes[token]
	s.mu.Unlock()
	if !ok || time.Since(prior.created) > 15*time.Minute {
		return Quote{}, errors.New("upload quote expired; choose the file again")
	}
	info, err := os.Lstat(prior.path)
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(prior.info, info) || prior.Size != info.Size() || !info.ModTime().Equal(prior.info.ModTime()) {
		return Quote{}, errors.New("file changed after the quote; choose it again")
	}
	price, err := s.ledger.StoragePriceForTerm(uint64(prior.Size), untilDeleted)
	if err != nil {
		return Quote{}, err
	}
	newToken, err := randomID(16)
	if err != nil {
		return Quote{}, err
	}
	prior.Token = newToken
	prior.Price = ledger.FormatAmount(price)
	prior.Balance = ledger.FormatAmount(s.ledger.Balance(s.wallet.Address()))
	prior.UntilDeleted = untilDeleted
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.quotes[token]; !ok || time.Since(prior.created) > 15*time.Minute {
		return Quote{}, errors.New("upload quote expired; choose the file again")
	}
	delete(s.quotes, token)
	s.quotes[newToken] = prior
	return prior.Quote, nil
}

func (s *Service) quoteStorage(path string, term *bool) (Quote, error) {
	s.op.RLock()
	defer s.op.RUnlock()
	if err := s.assertRunning(); err != nil {
		return Quote{}, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return Quote{}, err
	}
	if !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > MaxUploadBytes {
		return Quote{}, errors.New("choose a regular file within the development upload limit")
	}
	untilDeleted := s.cfg.Network.Ledger.OneTimeStorage()
	if term != nil {
		untilDeleted = *term
	}
	price, err := s.ledger.StoragePriceForTerm(uint64(info.Size()), untilDeleted)
	if err != nil {
		return Quote{}, err
	}
	token, err := randomID(16)
	if err != nil {
		return Quote{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, prior := range s.quotes {
		if time.Since(prior.created) > 15*time.Minute {
			delete(s.quotes, id)
		}
	}
	if len(s.quotes) >= 32 {
		return Quote{}, errors.New("too many open upload quotes")
	}
	q := Quote{untilDeleted, token, info.Name(), info.Size(), ledger.FormatAmount(price), ledger.FormatAmount(s.ledger.Balance(s.wallet.Address()))}
	s.quotes[token] = fileQuote{q, path, info, time.Now()}
	return q, nil
}

func (s *Service) Upload(token string, copies int) (FileSummary, error) {
	s.op.RLock()
	defer s.op.RUnlock()
	if err := s.assertRunning(); err != nil {
		return FileSummary{}, err
	}
	if s.cfg.Network.Ledger.IsLab() {
		return s.uploadAutomatically(token)
	}
	if copies < 3 || copies > 4 {
		return FileSummary{}, errors.New("choose three or four copies")
	}
	s.mu.Lock()
	q, ok := s.quotes[token]
	delete(s.quotes, token)
	s.mu.Unlock()
	if !ok || time.Since(q.created) > 15*time.Minute {
		return FileSummary{}, errors.New("upload quote expired; choose the file again")
	}
	ctx, cancel := context.WithTimeout(s.ctx, s.storageTransferTimeout(q.Size*int64(copies)))
	defer cancel()
	if _, err := s.rpc.Sync(ctx, s.cfg.Network.AuthorityPeerID); err != nil {
		return FileSummary{}, fmt.Errorf("synchronize balance first: %w", err)
	}
	price, err := s.ledger.StoragePriceForTerm(uint64(q.Size), q.UntilDeleted)
	if err != nil || ledger.FormatAmount(price) != q.Price {
		return FileSummary{}, errors.New("storage price changed; choose the file again for a new quote")
	}
	if s.ledger.Balance(s.wallet.Address()) < price {
		return FileSummary{}, errors.New("insufficient confirmed IBR for this storage payment; earn from verified hosting or receive a transfer first")
	}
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
		return FileSummary{}, errors.New("file changed after the quote; choose it again")
	}
	seed := s.wallet.Seed()
	defer clear(seed)
	var placements []repair.Placement
	var assignments []rewards.Assignment
	bindings := map[string]string{}
	m, err := filecrypto.Encrypt(seed, q.Name, io.LimitReader(input, q.Size+1), func(hash string, data []byte) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		replicas, err := s.node.Replicate(ctx, data, copies)
		if err != nil {
			return err
		}
		placements = append(placements, repair.Placement{Hash: hash, Copies: copies, Replicas: replicas})
		root := proof.MerkleRoot(data)
		for _, r := range replicas {
			address, ok := bindings[r.PeerID]
			if !ok {
				identity, e := s.rpc.GetIdentity(ctx, r.PeerID)
				if e != nil {
					return e
				}
				address = identity.Address()
				bindings[r.PeerID] = address
			}
			assignments = append(assignments, rewards.Assignment{Hash: hash, Root: root, Size: uint32(len(data)), PeerID: r.PeerID, Address: address, Addresses: r.Addresses})
		}
		return nil
	})
	if err != nil {
		return FileSummary{}, fmt.Errorf("encrypted upload incomplete: %w", err)
	}
	after, err := input.Stat()
	if err != nil {
		return FileSummary{}, err
	}
	if m.Size != q.Size || after.Size() != q.Size || !after.ModTime().Equal(info.ModTime()) {
		return FileSummary{}, errors.New("file changed while reading; upload was not committed")
	}
	sealed, err := filecrypto.SealManifest(seed, m)
	if err != nil {
		return FileSummary{}, err
	}
	leaseID, err := randomID(32)
	if err != nil {
		return FileSummary{}, err
	}
	slot := s.currentSlot(time.Now())
	l := rewards.Lease{ID: leaseID, ChainID: s.cfg.Network.Ledger.ChainID, LogicalBytes: uint64(m.Size), StartSlot: slot, UntilDeleted: q.UntilDeleted, EndSlot: s.cfg.Network.Ledger.LeaseEndForTerm(slot, q.UntilDeleted), Assignments: assignments}
	if err = l.Sign(s.cfg.Network.Ledger, s.wallet); err != nil {
		return FileSummary{}, err
	}
	unlock := s.lockFileWork(m.ID)
	defer unlock()
	s.spend.Lock()
	defer s.spend.Unlock()
	if s.walletQueueBusy() {
		return FileSummary{}, errors.New("confirmed wallet nonce is reserved for another payment")
	}
	tx, err := ledger.NewStoragePaymentForTerm(s.cfg.Network.Ledger, s.wallet, price, s.ledger.Nonce(s.wallet.Address())+1, l.ID, l.Weights(), l.LogicalBytes, l.UntilDeleted)
	if err != nil {
		return FileSummary{}, err
	}
	f := fileRecord{ID: m.ID, Name: m.Name, Size: m.Size, Price: ledger.FormatAmount(price), Created: time.Now().UTC().Format(time.RFC3339), Status: "Stored · awaiting payment submission", Manifest: sealed, Placements: placements, Lease: l, PaymentID: tx.ID(), PaymentNonce: tx.Nonce}
	// Persist recovery metadata BEFORE submitting money. An RPC failure must not
	// discard the only retrieval map for already acknowledged shard copies.
	s.mu.Lock()
	s.files[f.ID] = f
	err = s.saveCatalogLocked()
	if err != nil {
		delete(s.files, f.ID)
	}
	s.mu.Unlock()
	if err != nil {
		return FileSummary{}, err
	}
	if _, err = s.rpc.Register(ctx, s.cfg.Network.AuthorityPeerID, l, tx); err != nil {
		s.log("Encrypted copies stored; payment submission failed. Recovery metadata was saved.")
		return FileSummary{}, fmt.Errorf("copies and recovery metadata saved, but payment was not accepted: %w", err)
	}
	f.Status = "Stored · awaiting block confirmation"
	s.mu.Lock()
	s.files[f.ID] = f
	err = s.saveCatalogLocked()
	s.mu.Unlock()
	if err != nil {
		return FileSummary{}, err
	}
	s.log("Encrypted file stored on distinct peers. Storage payment is queued for proof verification.")
	return FileSummary{f.Lease.UntilDeleted, f.ID, f.Name, f.Size, f.Price, f.Created, f.Status}, nil
}

func (s *Service) FileName(id string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.files[id]
	if !ok || f.Deletion != nil {
		return "", errors.New("file unavailable")
	}
	return f.Name, nil
}

func (s *Service) DownloadTo(id, destination string) error {
	s.op.RLock()
	defer s.op.RUnlock()
	unlock := s.lockFileWork(id)
	defer unlock()
	if err := s.assertRunning(); err != nil {
		return err
	}
	s.mu.Lock()
	f, ok := s.files[id]
	s.mu.Unlock()
	if !ok || f.Deletion != nil {
		return errors.New("file unavailable")
	}
	if _, err := os.Lstat(destination); err == nil {
		return errors.New("choose a new filename; existing files are never overwritten")
	} else if !os.IsNotExist(err) {
		return err
	}
	seed := s.wallet.Seed()
	defer clear(seed)
	m, err := filecrypto.OpenManifest(seed, f.Manifest)
	if err != nil {
		return err
	}
	byHash := map[string][]p2p.Replica{}
	for _, p := range f.Placements {
		byHash[p.Hash] = p.Replicas
		for _, peerID := range f.Lease.StandbyPeers {
			byHash[p.Hash] = append(append([]p2p.Replica(nil), byHash[p.Hash]...), p2p.Replica{PeerID: peerID})
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(destination), ".shardvault-download-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err = tmp.Chmod(0600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(s.ctx, s.storageTransferTimeout(f.Size))
	defer cancel()
	if f.Puzzle && f.Lease.SpreadRoute != "" {
		s.addSpreadHints(ctx, f.Lease.ID, byHash)
	}
	var refreshed []repair.Placement
	if f.Lease.AutoRepair {
		lookup, stop := context.WithTimeout(ctx, 5*time.Second)
		holders, e := s.rpc.RepairLocations(lookup, s.cfg.Network.AuthorityPeerID, f.Lease.ID)
		stop()
		if e == nil && f.Lease.ValidateRepairLocations(holders) == nil {
			repaired := map[string][]p2p.Replica{}
			for _, a := range holders {
				repaired[a.Hash] = append(repaired[a.Hash], p2p.Replica{PeerID: a.PeerID, Addresses: a.Addresses})
			}
			for _, original := range f.Placements {
				holders := repaired[original.Hash]
				refreshed = append(refreshed, repair.Placement{Hash: original.Hash, Copies: len(holders), Replicas: holders})
				byHash[original.Hash] = append(append([]p2p.Replica(nil), holders...), original.Replicas...)
			}
		}
	}
	if err = s.downloadShards(s.withFileTransport(ctx), seed, m, byHash, tmp); err != nil {
		if !f.KeepEncrypted || s.ctx.Err() != nil {
			return err
		}
		if backupErr := s.restoreEncryptedStage(s.ctx, f, seed, m, tmp); backupErr != nil {
			return fmt.Errorf("%w (encrypted local backup unavailable: %v)", err, backupErr)
		}
		s.log("Network download incomplete. Verified and restored the encrypted backup on this device.")
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	// Linking within the same directory is atomic and refuses an existing name.
	// If the filesystem cannot hard-link, fail instead of publishing partial data.
	if err = os.Link(tmp.Name(), destination); err != nil {
		return fmt.Errorf("publish verified download without overwrite: %w", err)
	}
	if len(refreshed) > 0 {
		f.Placements = refreshed
		if err := s.storeRecord(f); err != nil {
			s.log("Downloaded file verified. Could not cache updated replica locations: " + err.Error())
		}
	}
	s.log("Download verified against its authenticated manifest and original SHA-256.")
	return nil
}

func (s *Service) Send(address, value string) (SendResult, error) {
	s.op.RLock()
	defer s.op.RUnlock()
	if err := s.assertRunning(); err != nil {
		return SendResult{}, err
	}
	amount, err := ledger.ParseAmount(value)
	if err != nil || amount == 0 || amount > ledger.MaxSupply {
		return SendResult{}, errors.New("enter a positive IBR amount with up to eight decimals")
	}
	if !wallet.ValidateAddress(address) {
		return SendResult{}, errors.New("invalid recipient IBR address")
	}
	id, wait, err := s.approveTransfer(address, amount)
	if err != nil {
		return SendResult{}, err
	}
	queued := SendResult{id, "Queued locally"}
	if wait {
		return queued, nil
	}
	ctx, cancel := context.WithTimeout(s.ctx, 45*time.Second)
	defer cancel()
	tx, err := s.advanceWalletQueue(ctx, id)
	if tx == nil {
		return queued, nil
	}
	if err != nil {
		return SendResult{tx.ID(), "Signed and saved for automatic retry"}, nil
	}
	if _, confirmed := s.ledger.ConfirmedTransaction(tx.ID()); confirmed {
		return SendResult{tx.ID(), "Confirmed"}, nil
	}
	return SendResult{tx.ID(), "Queued for block confirmation"}, nil
}

// RetryStorage is a separate, explicit user action. No background task silently
// signs a new payment; an accepted original request can safely be retried.
func (s *Service) RetryStorage(id string) (string, error) {
	s.op.RLock()
	defer s.op.RUnlock()
	if err := s.assertRunning(); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(s.ctx, 45*time.Second)
	defer cancel()
	if _, err := s.rpc.Sync(ctx, s.cfg.Network.AuthorityPeerID); err != nil {
		return "", err
	}
	unlock := s.lockFileWork(id)
	defer unlock()
	s.mu.Lock()
	f, ok := s.files[id]
	s.mu.Unlock()
	if !ok || f.Deletion != nil {
		return "", errors.New("file unavailable")
	}
	if f.NeedsQuote {
		return "", errors.New("choose the original file again for a new quote")
	}
	if f.QueuedUpload {
		funded, e := s.resumeQueuedUpload(ctx, &f)
		if e != nil {
			return "", e
		}
		if !funded {
			return "Queued for payment", nil
		}
		return "Upload resumed", nil
	}
	if f.PendingUpload != nil {
		stageCtx, stop := context.WithTimeout(s.ctx, s.storageTransferTimeout(uploadWireBytes(f.Lease)))
		defer stop()
		active, cancelUpload := s.activeUpload(stageCtx, id)
		defer cancelUpload()
		if err := s.resumeAutomaticUpload(active, &f); err != nil {
			return "", err
		}
		return "Upload resumed; waiting for proof confirmation.", nil
	}
	if f.ReceiptPayment != nil {
		if err := s.followStorageReceipt(ctx, &f); err != nil {
			return "", err
		}
		if f.NeedsQuote {
			return "", errors.New("payment conflict: review the wallet before uploading again")
		}
		if f.ReceiptPayment == nil {
			return "Storage payment is already confirmed.", nil
		}
		return "Original storage payment resubmitted. Waiting for proof verification.", nil
	}
	s.spend.Lock()
	defer s.spend.Unlock()
	if s.ledger.StoragePaidBy(f.Lease.ID, s.wallet.Address()) {
		return "Storage payment is already confirmed.", nil
	}
	if f.RevisionPending || f.PlacementsDirty {
		return "", errors.New("finish the existing repair amendment first")
	}
	current := s.currentSlot(time.Now())
	if f.Lease.EndSlot <= current {
		leaseID, err := randomID(32)
		if err != nil {
			return "", err
		}
		f.Lease.ID = leaseID
		f.Lease.Revision = 0
		f.Lease.StartSlot = current
		f.Lease.EndSlot = s.cfg.Network.Ledger.LeaseEndForTerm(current, f.Lease.UntilDeleted)
		if err = f.Lease.Sign(s.cfg.Network.Ledger, s.wallet); err != nil {
			return "", err
		}
	}
	price, err := s.ledger.StoragePriceForTerm(uint64(f.Size), f.Lease.UntilDeleted)
	if err == nil && f.Price != ledger.FormatAmount(price) {
		return "", errors.New("storage price changed; choose the file again for a new quote")
	}
	if err != nil {
		return "", err
	}
	if s.walletQueueBusy() && f.PaymentNonce <= s.ledger.Nonce(s.wallet.Address()) {
		return "", errors.New("an earlier wallet payment is awaiting confirmation")
	}
	tx, err := ledger.NewStoragePaymentForTerm(s.cfg.Network.Ledger, s.wallet, price, s.ledger.Nonce(s.wallet.Address())+1, f.Lease.ID, f.Lease.Weights(), f.Lease.LogicalBytes, f.Lease.UntilDeleted)
	if err != nil {
		return "", err
	}
	if f.PaymentNonce > s.ledger.Nonce(s.wallet.Address()) && f.PaymentID != tx.ID() {
		return "", errors.New("previous storage payment is awaiting confirmation")
	}
	f.PaymentNonce = tx.Nonce
	f.PaymentID = tx.ID()
	f.Status = "Stored · awaiting payment submission"
	if err = s.storeRecord(f); err != nil {
		return "", err
	}
	if _, err = s.rpc.Register(ctx, s.cfg.Network.AuthorityPeerID, f.Lease, tx); err != nil {
		return "", err
	}
	f.Status = "Stored · awaiting block confirmation"
	if err = s.storeRecord(f); err != nil {
		return "", err
	}
	return "Storage payment accepted; awaiting proof verification.", nil
}

func (s *Service) CatalogBackup() ([]byte, error) {
	// A snapshot must not queue an exclusive lifecycle operation behind a
	// large upload. That would also stall later wallet and message requests.
	s.op.RLock()
	defer s.op.RUnlock()
	if err := s.assertRunning(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.encodeCatalogLocked()
}
func (s *Service) ImportCatalog(path string) error {
	if !s.op.TryLock() {
		return errors.New("catalog is in use. Wait for active transfers to finish and try restoring again")
	}
	defer s.op.Unlock()
	if err := s.assertRunning(); err != nil {
		return err
	}
	data, err := localfs.Read(path, maxCatalogBytes)
	if err != nil {
		return err
	}
	incoming, err := decodeCatalog(data, s.wallet)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	merged := make(map[string]fileRecord, len(s.files)+len(incoming))
	for id, f := range s.files {
		merged[id] = f
	}
	for id, f := range incoming {
		if f.Lease.Verify(s.cfg.Network.Ledger) != nil {
			return errors.New("catalog belongs to another network")
		}
		if deleted, statErr := s.hasLocalDeletion(id); statErr != nil {
			return statErr
		} else if deleted {
			continue
		}
		if _, exists := merged[id]; !exists {
			merged[id] = f
		}
	}
	if len(merged) > 500 {
		return errors.New("catalog file limit reached")
	}
	old := s.files
	s.files = merged
	if err = s.saveCatalogLocked(); err != nil {
		s.files = old
		return err
	}
	return nil
}

// WriteExport creates only a user-selected NEW file. It never changes parent
// directory permissions or overwrites an existing document.
func WriteExport(path string, data []byte) error {
	return localfs.WriteNew(path, data)
}
