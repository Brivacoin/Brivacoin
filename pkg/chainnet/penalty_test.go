package chainnet

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/filecrypto"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/storage"
	"brivacoin.local/ibr/pkg/wallet"
)

// Three voting wallets, two independent hosts and an isolated second voter
// journal. Only the equivocating key's paid network references may be removed.
func TestCertifiedDoubleVotePurgesOnlyOwnersNetworkLeases(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	seats := []*wallet.Wallet{freshWallet(t), freshWallet(t), freshWallet(t)}
	sort.Slice(seats, func(i, j int) bool { return seats[i].Address() < seats[j].Address() })
	cfg := ledger.Config{ChainID: policy.PublicBetaPrefix + "community-open-sanctions", GenesisTime: time.Now().UTC().Truncate(time.Hour).Add(-3 * time.Hour).Unix(), EconomyVersion: policy.HourlyDualVersion}
	for _, w := range seats {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	now := func() time.Time { return time.Unix(cfg.GenesisTime+358*cfg.SlotSeconds(), 0) }
	var nodes []*Service
	var vaults []*storage.Vault
	for i, w := range append(seats, freshWallet(t), freshWallet(t)) {
		path := t.TempDir()
		var v *storage.Vault
		var err error
		if i >= len(seats) {
			v, err = storage.Create(filepath.Join(path, "data"), 4*storage.MinCapacity)
			must(err)
			defer v.Close()
			vaults = append(vaults, v)
		}
		seed, err := w.DeriveKey("p2p-test", nil)
		must(err)
		n, err := p2p.New(ctx, p2p.Config{Network: "penalty-test", AllowPrivate: true, Listen: []string{"/ip4/127.0.0.1/tcp/0"}, Identity: seed[:], Vault: v})
		must(err)
		defer n.Close()
		l, err := ledger.New(cfg)
		must(err)
		var engine *rewards.Engine
		if i < len(seats) {
			engine, err = rewards.New(rewards.Config{Ledger: l, Signer: w, Verifier: n, Now: now, StatePath: filepath.Join(path, "leases")})
			must(err)
		}
		s, err := New(n, w, l, engine, filepath.Join(path, "ledger.json"))
		must(err)
		defer s.Close()
		s.committeeClock = now
		if engine != nil {
			voter, err := ledger.OpenVoter(path, l, w)
			must(err)
			must(s.EnableCommittee(voter, w))
		}
		s.EnableAutomaticUploads("")
		for _, other := range nodes {
			must(n.Connect(ctx, other.Node.Addresses()[0]))
		}
		nodes = append(nodes, s)
	}
	hosts := nodes[len(seats):]
	must(hosts[0].RequestWelcome(ctx, ""))
	first, ok := hosts[0].Ledger.BlockAt(1)
	if !ok || len(first.Certificate) != cfg.Quorum() {
		t.Fatal("missing certified first block")
	}
	// Fanout accepts the fastest quorum. Choose an actual signer, regardless
	// of which loopback streams finished first.
	vote := first.Certificate[0]
	offender := nodes[vote.Member]
	honest := nodes[(int(vote.Member)+1)%len(seats)]
	remaining := nodes[(int(vote.Member)+2)%len(seats)]
	type upload struct {
		lease    rewards.Lease
		manifest *filecrypto.Manifest
		original []byte
		path     string
	}
	register := func(owner *Service, name string) upload {
		t.Helper()
		must(owner.RequestWelcome(ctx, ""))
		f := upload{original: bytes.Repeat([]byte(name), 32), path: filepath.Join(t.TempDir(), name)}
		must(os.WriteFile(f.path, f.original, 0600))
		var raw []byte
		m, err := filecrypto.Encrypt(owner.wallet.Seed(), name, bytes.NewReader(f.original), func(_ string, b []byte) error { raw = bytes.Clone(b); return nil })
		must(err)
		f.manifest = m
		l := rewards.Lease{LogicalBytes: uint64(m.Size), StartSlot: 357, EndSlot: cfg.LeaseEndForTerm(357, false)}
		for _, h := range hosts {
			l.Assignments = append(l.Assignments, rewards.Assignment{PeerID: h.Node.ID(), Address: h.wallet.Address(), Hash: m.Shards[0].Hash, Root: proof.MerkleRoot(raw), Size: uint32(len(raw))})
		}
		must(l.Sign(cfg, owner.wallet))
		price, err := owner.Ledger.StoragePriceForTerm(l.LogicalBytes, false)
		must(err)
		must(owner.ReserveUpload(ctx, l, price))
		for _, h := range hosts {
			_, err := owner.Node.PutForLease(ctx, h.Node.ID(), raw, l.ID)
			must(err)
		}
		until := time.Now().Add(8 * time.Second)
		for {
			err = owner.CheckUploadProofs(ctx, l.ID)
			if err == nil || time.Now().After(until) {
				must(err)
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		tx, err := ledger.NewStoragePaymentForTerm(cfg, owner.wallet, price, 1, l.ID, l.Weights(), l.LogicalBytes, false)
		must(err)
		_, err = owner.Register(ctx, "", l, tx)
		must(err)
		f.lease = l
		return f
	}
	bad := register(offender, "offender.txt")
	good := register(honest, "innocent.txt")
	must(nodes[0].SettleCommitteeStorage(ctx))
	addr := offender.wallet.Address()
	badHash := bad.manifest.Shards[0].Hash
	for i, h := range hosts {
		for _, file := range []upload{bad, good} {
			if !h.Ledger.StoragePaidBy(file.lease.ID, file.lease.Owner()) || !vaults[i].HasLease(file.manifest.Shards[0].Hash, file.lease.ID) {
				t.Fatal("missing paid replica", i)
			}
		}
	}
	// A second, unrelated reference on just one host protects the same bytes.
	sharedID := fmt.Sprintf("%x", sha256.Sum256([]byte("independent local reference")))
	raw, err := vaults[1].Get(badHash)
	must(err)
	_, err = vaults[1].PutForLease(raw, sharedID)
	must(err)

	fork, err := ledger.New(cfg)
	must(err)
	other, err := fork.MakeWelcomeBlock(first.Slot, freshWallet(t).Address())
	must(err)
	var promises []ledger.Promise
	var approvals []ledger.Attestation
	var duplicate *ledger.Voter
	for _, w := range []*wallet.Wallet{offender.wallet, honest.wallet} {
		v, err := ledger.OpenVoter(t.TempDir(), fork, w)
		must(err)
		defer v.Close()
		if w == offender.wallet {
			duplicate = v
		}
		p, _, err := v.Prepare(other.Height, other.PreviousHash, vote.Ballot)
		must(err)
		promises = append(promises, p)
		a, err := cfg.SignApproval(other, w)
		must(err)
		approvals = append(approvals, a)
	}
	other.Approvals = approvals
	conflict, err := duplicate.Accept(other, now(), vote.Ballot, promises)
	must(err)
	if !cfg.VerifyAttestation(other, conflict) || other.Hash() == first.Hash() {
		t.Fatal("expected distinct authenticated commitment")
	}
	sendConflict := func(a ledger.Attestation) {
		t.Helper()
		other.Certificate = []ledger.Attestation{a}
		if _, err := hosts[1].call(ctx, hosts[0].Node.ID(), request{Method: "committee-commit", Certified: &other}); err == nil {
			t.Fatal("replaced certified history")
		}
		must(hosts[0].SettlePenalties(ctx))
	}
	before := honest.Ledger.Height()
	forged := conflict
	forged.Signature = bytes.Clone(conflict.Signature)
	forged.Signature[0] ^= 1
	sendConflict(forged)
	must(honest.SettlePenalties(ctx))
	if honest.Ledger.Height() != before || honest.Ledger.Banned(addr) {
		t.Fatal("invalid signature caused a sanction")
	}
	sendConflict(conflict)
	must(hosts[0].PurgePenalizedUploads(ctx, vaults[0]))
	if honest.Ledger.Height() != before || !vaults[0].HasLease(badHash, bad.lease.ID) {
		t.Fatal("observer acted without consensus")
	}
	must(honest.SettlePenalties(ctx))
	for i, s := range nodes {
		b, ok := s.Ledger.BlockAt(before + 1)
		if !ok || b.Penalty == nil || len(b.Certificate) < cfg.Quorum() || !s.Ledger.Banned(addr) || s.Ledger.Banned(honest.wallet.Address()) {
			t.Fatal("wrong certified ban", i)
		}
		contracts := s.Ledger.SanctionedContracts()
		if len(contracts) != 1 || contracts[bad.lease.ID] != addr {
			t.Fatal("wrong purge scope", i, contracts)
		}
	}
	if offender.ActiveValidator() || !honest.ActiveValidator() || !remaining.ActiveValidator() {
		t.Fatal("wrong voting authority after ban")
	}
	must(honest.Engine.ApplySanctions())
	if err := hosts[0].PurgePenalizedUploads(ctx, vaults[0]); err == nil || !vaults[0].HasLease(badHash, bad.lease.ID) {
		t.Fatal("purged without independent custody quorum")
	}
	must(remaining.Engine.ApplySanctions())
	for i, h := range hosts {
		v := vaults[i]
		must(h.PurgePenalizedUploads(ctx, v))
		must(h.PurgePenalizedUploads(ctx, v))
		if v.HasLease(badHash, bad.lease.ID) || v.Has(badHash) != (i == 1) {
			t.Fatal("incorrect ciphertext reference count after purge", i)
		}
		if !v.HasLease(good.manifest.Shards[0].Hash, good.lease.ID) {
			t.Fatal("innocent lease lost", i)
		}
		var recovered bytes.Buffer
		must(filecrypto.Decrypt(honest.wallet.Seed(), good.manifest, v.Get, &recovered))
		if !bytes.Equal(recovered.Bytes(), good.original) {
			t.Fatal("unrelated file changed", i)
		}
	}
	if !vaults[1].HasLease(badHash, sharedID) {
		t.Fatal("independent reference removed")
	}
	for _, f := range []upload{bad, good} {
		got, err := os.ReadFile(f.path)
		must(err)
		if !bytes.Equal(got, f.original) {
			t.Fatal("modified private original")
		}
	}
	saved, err := ledger.LoadAt(honest.LedgerPath, cfg, time.Now())
	must(err)
	if !saved.Banned(addr) || saved.Tip() != honest.Ledger.Tip() {
		t.Fatal("ban lost on replay")
	}
}
