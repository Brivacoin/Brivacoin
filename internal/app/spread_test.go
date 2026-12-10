package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/chainnet"
	"brivacoin.local/ibr/pkg/filecrypto"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/repair"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/storage"
	"brivacoin.local/ibr/pkg/wallet"
)

// These are real, independent loopback transports, wallets and on-disk vaults.
// The uploader and the original holder are both ordinary clients. Once the
// upload settles, the uploader is stopped before any new host takes a piece.
func TestSpreadAfterOwnerStops(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	keys := []*wallet.Wallet{appWallet(t), appWallet(t), appWallet(t)}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Address() < keys[j].Address() })
	cfg := ledger.Config{EconomyVersion: policy.HourlyDualVersion, ChainID: policy.PublicBetaPrefix + "spread", GenesisTime: time.Now().Truncate(time.Hour).Add(-time.Hour).Unix()}
	for _, k := range keys {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, k.Address())
	}
	boot := func(s *Service, signer *wallet.Wallet) {
		t.Helper()
		key, err := s.wallet.DeriveKey("spread-test", nil)
		must(err)
		n, err := p2p.New(ctx, p2p.Config{Network: "spread-loopback", GenesisHash: ledger.GenesisID(cfg), Listen: []string{"/ip4/127.0.0.1/tcp/0"}, AllowPrivate: true, Identity: key[:], Vault: s.vault})
		must(err)
		s.node = n
		t.Cleanup(func() { _ = n.Close() })
		if signer != nil {
			s.engine, err = rewards.New(rewards.Config{Ledger: s.ledger, Signer: signer, Verifier: n, StatePath: filepath.Join(s.dir, "leases")})
			must(err)
		}
		r, err := chainnet.New(n, s.wallet, s.ledger, s.engine, filepath.Join(s.dir, "ledger.json"))
		must(err)
		s.rpc = r
		t.Cleanup(r.Close)
		if signer != nil {
			v, err := ledger.OpenVoter(s.dir, s.ledger, signer)
			must(err)
			must(r.EnableCommittee(v, signer))
		}
		r.EnableAutomaticUploads("")
	}
	var voters []*Service
	connect := func(s *Service, targets ...*Service) {
		t.Helper()
		for _, target := range targets {
			must(s.node.Connect(ctx, target.node.Addresses()[0]))
		}
	}
	join := func(signer *wallet.Wallet, slots int64) *Service {
		t.Helper()
		s, err := newService(t.TempDir())
		must(err)
		s.wallet = appWallet(t)
		s.ctx = ctx
		s.cfg.Network.Ledger = cfg
		s.ledger, err = ledger.New(cfg)
		must(err)
		v, err := storage.Create(filepath.Join(s.dir, "vault"), storage.MinCapacity*slots)
		must(err)
		s.vault = v
		t.Cleanup(func() { _ = v.Close() })
		boot(s, signer)
		connect(s, voters...)
		return s
	}
	for _, k := range keys {
		voters = append(voters, join(k, 3))
	}
	owner, primary := join(nil, 1), join(nil, 11)
	connect(owner, primary)
	must(owner.rpc.RequestWelcome(ctx, ""))
	original := bytes.Repeat([]byte("newly discovered encrypted storage\n"), 100)
	slot, _ := rewards.LatestCompletedSlot(cfg, time.Now())
	lease := rewards.Lease{SpreadRoute: "tor", LogicalBytes: uint64(len(original)), StartSlot: slot, EndSlot: cfg.LeaseEndForTerm(slot, false)}
	var pieces [][]byte
	var placements []repair.Placement
	seed := owner.wallet.Seed()
	defer clear(seed)
	m, err := filecrypto.EncryptPuzzle(seed, "spread.txt", bytes.NewReader(original), int64(len(original)), 10, func(hash string, b []byte) error {
		pieces = append(pieces, bytes.Clone(b))
		a := rewards.Assignment{PeerID: primary.node.ID(), Address: primary.wallet.Address(), Hash: hash, Size: uint32(len(b)), Root: proof.MerkleRoot(b)}
		lease.Assignments = append(lease.Assignments, a)
		placements = append(placements, repair.Placement{Hash: hash, Copies: 1, Replicas: []p2p.Replica{{PeerID: a.PeerID}}})
		return nil
	})
	must(err)
	if len(pieces) != 10 {
		t.Fatalf("wanted ten distinct puzzle records, got %d", len(pieces))
	}
	sealed, err := filecrypto.SealManifest(seed, m)
	must(err)
	must(lease.Sign(cfg, owner.wallet))
	changed := lease
	changed.SpreadRoute = ""
	if changed.Verify(cfg) == nil {
		t.Fatal("unsigned change to distribution authority")
	}
	fee, err := owner.ledger.StoragePriceForTerm(lease.LogicalBytes, false)
	must(err)
	tx, err := ledger.NewStoragePaymentForTerm(cfg, owner.wallet, fee, 1, lease.ID, lease.Weights(), lease.LogicalBytes, false)
	must(err)
	must(owner.rpc.ReserveUpload(ctx, lease, fee))
	for _, b := range pieces {
		_, err = owner.node.PutForLease(ctx, primary.node.ID(), b, lease.ID)
		must(err)
	}
	proofCtx, stopProofs := context.WithTimeout(ctx, 8*time.Second)
	defer stopProofs()
	for {
		err = owner.rpc.CheckUploadProofs(proofCtx, lease.ID)
		if err == nil {
			break
		}
		select {
		case <-proofCtx.Done():
			t.Fatalf("staging proofs unavailable: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
	}
	_, err = owner.rpc.Register(ctx, "", lease, tx)
	must(err)
	voters[0].spreadRound(ctx, "")
	if voters[0].vault.Stats().Shards != 0 {
		t.Fatal("unpaid data was redistributed")
	}
	must(voters[0].rpc.SettleCommitteeStorage(ctx))
	_, err = owner.rpc.Sync(ctx, "")
	must(err)
	if !owner.ledger.StoragePaidBy(lease.ID, owner.wallet.Address()) {
		t.Fatal("missing signed payment")
	}
	owner.files[m.ID] = fileRecord{ID: m.ID, Name: m.Name, Size: m.Size, Puzzle: true, FileMode: "tor", Manifest: sealed, Placements: placements, Lease: lease, PaymentID: tx.ID(), PaymentNonce: 1}
	owner.rpc.Close()
	must(owner.node.Close())

	// All three new holders compete for the first bundle after the uploader
	// stops. A lost race is retried at the next available bundle.
	var race sync.WaitGroup
	start := make(chan struct{})
	for _, v := range voters {
		_, err = v.rpc.Sync(ctx, "")
		must(err)
	}
	for _, v := range voters {
		race.Add(1)
		go func(s *Service) {
			defer race.Done()
			<-start
			s.spreadRound(ctx, "")
		}(v)
	}
	close(start)
	race.Wait()

	// Nine additional willing providers. The tenth new one must get nothing.
	var recipients []*Service
	var first *Service
	for i := 0; i < 10; i++ {
		var s *Service
		if i < len(voters) {
			s = voters[i]
		} else {
			s = join(nil, 3)
			connect(s, primary)
			_, err = s.rpc.Sync(ctx, "")
			must(err)
		}
		if s.vault.Stats().Shards == 0 {
			s.spreadRound(ctx, "")
		}
		count := s.vault.Stats().Shards
		if i == 9 {
			if count != 0 {
				t.Fatal("an eleventh distinct host received fragments")
			}
			break
		}
		if count == 2 {
			if first != nil {
				t.Fatal("two hosts claimed the first group")
			}
			first = s
		} else if count != 1 {
			t.Fatalf("host %d received %d of %d records; logs %v", i+2, count, len(pieces), s.logs)
		}
		s.spreadRound(ctx, "")
		if s.vault.Stats().Shards != count {
			t.Fatal("duplicate or expanded grant after retry")
		}
		recipients = append(recipients, s)
	}
	// Hold a valid retry in memory to model a delayed delivery after deletion.
	if first == nil {
		t.Fatal("no host won the first group")
	}
	retry, ok := first.rpc.NextSpread(ctx, "")
	if !ok || retry.ID != lease.ID || len(retry.Parts) != 2 || retry.Parts[0].Hash != lease.Assignments[0].Hash || !first.vault.HasLease(retry.Parts[0].Hash, lease.ID) {
		t.Fatal("winning recipient did not retain its two-piece assignment")
	}
	if len(primary.rpc.SpreadLocations(ctx, lease.ID)) != 0 {
		t.Fatal("primary provider could read the owner's custody map")
	}
	if primary.vault.Stats().Shards != len(pieces) {
		t.Fatal("redistribution dropped primary data")
	}
	primary.rpc.Close()
	must(primary.node.Close())
	boot(owner, nil)
	// Providers reconnect to the restarted uploader with fresh peer exchanges.
	for _, s := range recipients {
		connect(s, owner)
	}
	// There is no local encrypted backup and no original provider online.
	hints := owner.rpc.SpreadLocations(ctx, lease.ID)
	if len(hints) != len(pieces) {
		t.Fatalf("incomplete custody map: %d hints", len(hints))
	}
	dst := filepath.Join(t.TempDir(), "retrieved")
	must(owner.DownloadTo(m.ID, dst))
	restored, err := os.ReadFile(dst)
	must(err)
	if !bytes.Equal(restored, original) {
		t.Fatal("restored data mismatch")
	}
	_, err = owner.rpc.Sync(ctx, "")
	must(err)
	if owner.ledger.Nonce(owner.wallet.Address()) != 1 {
		t.Fatal("additional charge after redistribution")
	}
	refs, err := owner.rpc.RevokeStorage(ctx, "", lease)
	must(err)
	for _, s := range recipients {
		var hashes []string
		for _, ref := range refs {
			if ref.PeerID == s.node.ID() {
				hashes = append(hashes, ref.Hash)
			}
		}
		if len(hashes) != s.vault.Stats().Shards {
			t.Fatal("missing cleanup references for a replica")
		}
		// As in the deletion worker, a missing acknowledgement is retried.
		for attempt := 0; attempt < 3; attempt++ {
			_, err = owner.rpc.PurgeStorage(ctx, s.node.ID(), lease.ID, hashes)
			if err == nil || ctx.Err() != nil {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err != nil {
			var approvals []bool
			for _, v := range voters {
				approvals = append(approvals, v.engine.AllowPurge(owner.wallet.Address(), lease.ID, hashes[0], s.node.ID()))
			}
			t.Fatalf("purge failed: %v, approvals %v", err, approvals)
		}
		s.spreadRound(ctx, "")
		if s.vault.Stats().Shards != 0 {
			t.Fatal("revoked copy remained or was recreated")
		}
	}
	if err = first.rpc.StoreSpread(ctx, retry, pieces[0]); err == nil || first.vault.HasLease(retry.Parts[0].Hash, lease.ID) {
		t.Fatal("expired copy request re-admitted after revocation")
	}
}
