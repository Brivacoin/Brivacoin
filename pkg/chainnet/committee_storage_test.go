package chainnet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/storage"
	"brivacoin.local/ibr/pkg/wallet"
	"github.com/libp2p/go-libp2p/core/network"
)

func TestStorageAfterFirstCommitteeMemberStops(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	keys := []*wallet.Wallet{freshWallet(t), freshWallet(t), freshWallet(t), freshWallet(t), freshWallet(t)}
	sort.Slice(keys[:3], func(i, j int) bool { return keys[i].Address() < keys[j].Address() })
	cfg := ledger.Config{ChainID: policy.PublicBetaPrefix + "committee-storage", GenesisTime: time.Now().Truncate(time.Hour).Add(-time.Hour).Unix()}
	for _, w := range keys[:3] {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	var nodes []*Service
	var hostVault, spareVault *storage.Vault
	for i, w := range keys {
		path := t.TempDir()
		var vault *storage.Vault
		var err error
		if i == 4 || i == 2 {
			vault, err = storage.Create(filepath.Join(path, "data"), storage.MinCapacity)
			if err != nil {
				t.Fatal(err)
			}
			defer vault.Close()
			if i == 4 {
				hostVault = vault
			} else {
				spareVault = vault
			}
		}
		id, err := w.DeriveKey("p2p-test", nil)
		if err != nil {
			t.Fatal(err)
		}
		n, err := p2p.New(ctx, p2p.Config{Network: "committee-storage-test", AllowPrivate: true, Listen: []string{"/ip4/127.0.0.1/tcp/0"}, Identity: id[:], Vault: vault})
		if err != nil {
			t.Fatal(err)
		}
		defer n.Close()
		l, err := ledger.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var eng *rewards.Engine
		if i < 3 {
			eng, err = rewards.New(rewards.Config{Ledger: l, Signer: w, Verifier: n, StatePath: filepath.Join(path, "leases")})
			if err != nil {
				t.Fatal(err)
			}
		}
		s, err := New(n, w, l, eng, filepath.Join(path, "ledger.json"))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if i < 3 {
			v, err := ledger.OpenVoter(path, l, w)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.EnableCommittee(v, w); err != nil {
				t.Fatal(err)
			}
		}
		s.EnableAutomaticUploads("")
		for _, old := range nodes {
			if err = n.Connect(ctx, old.Node.Addresses()[0]); err != nil {
				t.Fatal(err)
			}
		}
		nodes = append(nodes, s)
	}
	owner, host := nodes[3], nodes[4]
	if err := owner.RequestWelcome(ctx, ""); err != nil {
		t.Fatal(err)
	}
	nodes[0].Close()
	_ = nodes[0].Node.Close()
	raw := bytes.Repeat([]byte("ciphertext"), 32)
	hash := fmt.Sprintf("%x", sha256.Sum256(raw))
	slot, ok := rewards.LatestCompletedSlot(cfg, time.Now())
	if !ok {
		t.Fatal("no slot")
	}
	as := rewards.Assignment{Hash: hash, Root: proof.MerkleRoot(raw), Size: uint32(len(raw)), PeerID: host.Node.ID(), Address: keys[4].Address()}
	lease := rewards.Lease{LogicalBytes: uint64(len(raw) - 16), StartSlot: slot, EndSlot: slot + 100, Assignments: []rewards.Assignment{as}}
	if err := lease.Sign(cfg, keys[3]); err != nil {
		t.Fatal(err)
	}
	price, err := owner.Ledger.MonthlyStoragePrice(lease.LogicalBytes)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewStoragePayment(cfg, keys[3], price, 1, lease.ID, lease.Weights())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Register(ctx, "", lease, tx); err != nil {
		t.Fatal(err)
	}
	if err = nodes[1].SettleCommitteeStorage(ctx); err == nil {
		t.Fatal("rewarded missing ciphertext")
	}
	if _, err = owner.Node.PutForLease(ctx, host.Node.ID(), raw, lease.ID); err != nil {
		t.Fatal(err)
	}
	if err = nodes[1].SettleCommitteeStorage(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = owner.Sync(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if _, ok := owner.Ledger.ConfirmedTransaction(tx.ID()); !ok {
		t.Fatal("storage payment missing")
	}
	b, ok := owner.Ledger.BlockAt(owner.Ledger.Height())
	if !ok || len(b.Certificate) < cfg.Quorum() || len(b.VerifiedHosts) != 1 || b.VerifiedHosts[0].Bytes != uint64(len(raw)) {
		t.Fatal("missing certified reward for stored bytes")
	}
	got, err := owner.Node.ReadReplica(ctx, host.Node.ID(), hash)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("stored bytes mismatch", err)
	}
	spare := nodes[2]
	next := lease
	next.Revision++
	newHost := as
	newHost.PeerID = spare.Node.ID()
	newHost.Address = keys[2].Address()
	next.Assignments = append([]rewards.Assignment{as}, newHost)
	if err := next.Sign(cfg, keys[3]); err != nil {
		t.Fatal(err)
	}
	if err := owner.Revise(ctx, "", next); err != nil {
		t.Fatal("committee repair revision", err)
	}
	if _, err := owner.Node.PutForLease(ctx, spare.Node.ID(), got, lease.ID); err != nil {
		t.Fatal("new repair host admission", err)
	}
	readBack, err := owner.Node.ReadReplica(ctx, spare.Node.ID(), hash)
	if err != nil || !bytes.Equal(readBack, raw) {
		t.Fatal("repair ciphertext did not match", err)
	}
	// Rotate the quorum. Node 0 was offline for registration, payment and
	// revision. Node 1 now stops. Only node 2 retains the custody records.
	restart := func(index int, contacts ...*Service) *Service {
		t.Helper()
		path := nodes[index].LedgerPath
		dir := filepath.Dir(path)
		l, err := ledger.LoadAt(path, cfg, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		w := keys[index]
		id, err := w.DeriveKey("p2p-test", nil)
		if err != nil {
			t.Fatal(err)
		}
		n, err := p2p.New(ctx, p2p.Config{Network: "committee-storage-test", AllowPrivate: true, Listen: []string{"/ip4/127.0.0.1/tcp/0"}, Identity: id[:]})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = n.Close() })
		eng, err := rewards.New(rewards.Config{Ledger: l, Signer: w, Verifier: n, StatePath: filepath.Join(dir, "leases")})
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(n, w, l, eng, path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		v, err := ledger.OpenVoter(dir, l, w)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.EnableCommittee(v, w); err != nil {
			t.Fatal(err)
		}
		for _, p := range contacts {
			if err = n.Connect(ctx, p.Node.Addresses()[0]); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = s.Sync(ctx, ""); err != nil {
			t.Fatal(err)
		}
		if err = s.SyncCommitteeLeases(ctx); err != nil {
			t.Fatal(err)
		}
		nodes[index] = s
		return s
	}
	nodes[1].Close()
	_ = nodes[1].Node.Close()
	back := restart(0, spare, owner, host)
	if err := back.Engine.AuthorizeUpload(lease.Owner(), spare.Node.ID(), lease.ID, hash, as.Size); err != nil {
		t.Fatal("returning validator did not recover certified lease and signed revision", err)
	}
	// One non-voting peer keeps its TCP connection but stops answering
	// ledger queries. The two live voters still know the entire custody
	// history and can validate both revocation and purge.
	slow, err := p2p.New(ctx, p2p.Config{Network: "committee-storage-test", AllowPrivate: true, Listen: []string{"/ip4/127.0.0.1/tcp/0"}})
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Close()
	resume := make(chan struct{})
	defer close(resume)
	slow.Host().SetStreamHandler(owner.protocol, func(stream network.Stream) {
		defer stream.Close()
		select {
		case <-resume:
		case <-ctx.Done():
		}
	})
	for _, target := range []*Service{owner, host} {
		if err := slow.Connect(ctx, target.Node.Addresses()[0]); err != nil {
			t.Fatal(err)
		}
	}
	revokeCtx, stopRevoke := context.WithTimeout(ctx, 3*time.Second)
	defer stopRevoke()
	if a, err := owner.RevokeStorage(revokeCtx, "", next); err != nil || len(a) != 2 {
		t.Fatal("quorum revocation", a, err)
	}
	purgeCtx, stopPurge := context.WithTimeout(ctx, 4*time.Second)
	defer stopPurge()
	if _, err := owner.PurgeStorage(purgeCtx, host.Node.ID(), lease.ID, []string{hash}); err != nil || hostVault.Has(hash) {
		t.Fatal("remote purge failed", err)
	}
	_ = slow.Close()
	if _, err := owner.PurgeStorage(ctx, spare.Node.ID(), lease.ID, []string{hash}); err != nil || spareVault.Has(hash) {
		t.Fatal("repair copy survived deletion", err)
	}
	returned := restart(1, back, spare, owner, host)
	if !returned.Engine.AllowPurge(lease.Owner(), lease.ID, hash, spare.Node.ID()) {
		t.Fatal("returning signer did not recover owner-signed revocation")
	}
	if _, err := owner.Node.PutForLease(ctx, host.Node.ID(), raw, lease.ID); err == nil {
		t.Fatal("revoked lease admitted ciphertext")
	}
}
