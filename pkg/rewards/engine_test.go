package rewards

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/wallet"
	libcrypto "github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"
)

type fakeVerifier struct {
	mu    sync.Mutex
	data  map[string][]byte
	fail  map[string]string
	calls int
}

func (f *fakeVerifier) RequestProof(ctx context.Context, peerID, hash string, index uint32) (proof.Proof, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if err := ctx.Err(); err != nil {
		return proof.Proof{}, err
	}
	switch f.fail[peerID] {
	case "offline":
		return proof.Proof{}, errors.New("peer offline")
	case "timeout":
		return proof.Proof{}, context.DeadlineExceeded
	}
	p, err := proof.Build(f.data[peerID+"/"+hash], index)
	if err != nil {
		return proof.Proof{}, err
	}
	switch f.fail[peerID] {
	case "tamper":
		p.Leaf[0] ^= 1
	case "wrong-index":
		p.Index++
	case "wrong-size":
		p.TotalBytes++
	}
	return p, nil
}

func (f *fakeVerifier) setFailure(peerID, mode string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail[peerID] = mode
}
func (f *fakeVerifier) put(peerID, hash string, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.data[peerID+"/"+hash] = append([]byte(nil), data...)
}

type rewardHost struct {
	peer   string
	wallet *wallet.Wallet
}
type rewardFixture struct {
	engine    *Engine
	cfg       Config
	chain     ledger.Config
	validator *wallet.Wallet
	hosts     []rewardHost
	fake      *fakeVerifier
}

func randomWallet(t *testing.T) *wallet.Wallet {
	t.Helper()
	w, err := wallet.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return w
}

func newRewardFixture(t *testing.T) rewardFixture {
	t.Helper()
	validator := randomWallet(t)
	chain := ledger.Config{ChainID: "ibr-reward-test-v2", GenesisTime: 0, ValidatorPublicKey: validator.PublicKey()}
	l, err := ledger.New(chain)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeVerifier{data: map[string][]byte{}, fail: map[string]string{}}
	dir := t.TempDir()
	cfg := Config{Ledger: l, Signer: validator, Verifier: fake, LedgerPath: filepath.Join(dir, "ledger.json"), StatePath: filepath.Join(dir, "coordinator.enc"), Now: func() time.Time { return time.Unix(0, 0) }}
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	f := rewardFixture{engine: e, cfg: cfg, chain: chain, validator: validator, fake: fake}
	for i := 0; i < 4; i++ {
		key, _, err := libcrypto.GenerateEd25519Key(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		id, err := peer.IDFromPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		f.hosts = append(f.hosts, rewardHost{id.String(), randomWallet(t)})
	}
	return f
}

// The random bytes represent already encrypted shard content. The proof engine
// only handles ciphertext, so this test does not supply a decryption key to it.
func (f rewardFixture) lease(t *testing.T, owner *wallet.Wallet, logical uint64, hosts []rewardHost) Lease {
	t.Helper()
	data := make([]byte, logical+16)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(data)
	id := make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	l := Lease{ID: hex.EncodeToString(id), ChainID: f.chain.ChainID, LogicalBytes: logical, StartSlot: 0, EndSlot: MonthSlots}
	for _, host := range hosts {
		a := Assignment{Hash: hex.EncodeToString(hash[:]), Root: proof.MerkleRoot(data), Size: uint32(len(data)), PeerID: host.peer, Address: host.wallet.Address()}
		l.Assignments = append(l.Assignments, a)
		f.fake.put(a.PeerID, a.Hash, data)
	}
	if err := l.Sign(f.chain, owner); err != nil {
		t.Fatal(err)
	}
	return l
}

func (f rewardFixture) bootstrap(t *testing.T) Lease {
	t.Helper()
	l := f.lease(t, f.hosts[0].wallet, 8192, f.hosts[:3])
	if err := f.engine.RegisterTrustedBootstrap(l); err != nil {
		t.Fatal(err)
	}
	return l
}

func (f rewardFixture) tick(t *testing.T, slot uint64) Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := f.engine.Tick(ctx, time.Unix(int64(slot+1)*ledger.SecondsPerSlot, 0))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func cloneLeaseForTest(l Lease) Lease {
	b, _ := json.Marshal(l)
	var out Lease
	_ = json.Unmarshal(b, &out)
	return out
}

func TestSignedLeaseValidationAndPrice(t *testing.T) {
	f := newRewardFixture(t)
	l := f.lease(t, f.hosts[0].wallet, 10000, f.hosts[:3])
	if err := l.Verify(f.chain); err != nil {
		t.Fatal(err)
	}
	different := f.chain
	different.ChainID = "another-chain"
	if err := l.Verify(different); err == nil {
		t.Fatal("cross-chain lease accepted")
	}
	bad := cloneLeaseForTest(l)
	bad.Assignments[0].Size++
	if err := bad.Verify(f.chain); err == nil {
		t.Fatal("altered lease signature accepted")
	}
	bad = cloneLeaseForTest(l)
	bad.Assignments[1] = bad.Assignments[0]
	if err := bad.Sign(f.chain, f.hosts[0].wallet); err == nil {
		t.Fatal("duplicate shard replica accepted")
	}
	bad = cloneLeaseForTest(l)
	bad.EndSlot = bad.StartSlot
	if err := bad.Sign(f.chain, f.hosts[0].wallet); err == nil {
		t.Fatal("zero-duration lease accepted")
	}
	for bytes, expected := range map[uint64]ledger.Amount{0: 1, 1: 1, 10000: 5, 100_000_000_000: ledger.AtomsPerIBR / 2} {
		value, err := MonthlyPrice(bytes)
		if err != nil || value != expected {
			t.Fatalf("price(%d)=%d, error %v", bytes, value, err)
		}
	}
	if _, err := MonthlyPrice(2<<40 + 1); err == nil {
		t.Fatal("oversized file priced")
	}
}

func TestLeasesAndPendingPaymentsBindExactGenesis(t *testing.T) {
	f := newRewardFixture(t)
	owner := f.hosts[0].wallet
	l := f.lease(t, owner, 10000, f.hosts[:3])
	otherChain := f.chain
	// Keep the human-readable chain ID and signing validator identical. Only
	// the genesis timestamp distinguishes these two network histories.
	otherChain.GenesisTime += ledger.SecondsPerSlot
	if ledger.GenesisID(otherChain) == ledger.GenesisID(f.chain) {
		t.Fatal("test requires distinct genesis fingerprints")
	}
	if err := l.VerifySignature(); err != nil {
		t.Fatal(err)
	}
	if l.GenesisID != ledger.GenesisID(f.chain) || l.Verify(otherChain) == nil {
		t.Fatal("lease was not bound to the exact genesis")
	}
	changed := cloneLeaseForTest(l)
	changed.GenesisID = ledger.GenesisID(otherChain)
	if changed.VerifySignature() == nil {
		t.Fatal("lease signature did not cover genesis")
	}
	retarget := cloneLeaseForTest(l)
	if err := retarget.Sign(otherChain, owner); err == nil {
		t.Fatal("repair signing silently retargeted an existing lease")
	}
	missing := cloneLeaseForTest(l)
	missing.GenesisID = ""
	if missing.VerifySignature() == nil {
		t.Fatal("legacy lease missing genesis accepted")
	}
	otherLedger, err := ledger.New(otherChain)
	if err != nil {
		t.Fatal(err)
	}
	otherCfg := f.cfg
	otherCfg.Ledger = otherLedger
	otherNow := time.Unix(otherChain.GenesisTime+ledger.SecondsPerSlot, 0)
	otherCfg.Now = func() time.Time { return otherNow }
	otherCfg.StatePath, otherCfg.LedgerPath = "", ""
	otherEngine, err := New(otherCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := otherEngine.RegisterTrustedBootstrap(l); err == nil {
		t.Fatal("bootstrap lease replayed into a different genesis")
	}
	if err := otherEngine.Revise(l); err == nil {
		t.Fatal("lease revision admitted from a different genesis")
	}

	// Fund the same payer on the second devnet through an ordinary signed hour.
	b, err := otherLedger.MakeBlock(0, nil, []ledger.HostWeight{{Address: owner.Address(), Bytes: 10000}})
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Sign(f.validator); err != nil {
		t.Fatal(err)
	}
	if err = otherLedger.ApplyBlock(b, otherCfg.Now()); err != nil {
		t.Fatal(err)
	}
	// An owner may deliberately authorize the same content on the second chain;
	// both its lease and payment still need independent genesis-bound signatures.
	otherLease := Lease{
		ID:           l.ID,
		LogicalBytes: l.LogicalBytes,
		StartSlot:    l.StartSlot,
		EndSlot:      l.EndSlot,
		Assignments:  append([]Assignment(nil), l.Assignments...),
	}
	if err := otherLease.Sign(otherChain, owner); err != nil {
		t.Fatal(err)
	}
	price, _ := MonthlyPrice(l.LogicalBytes)
	payment, err := ledger.NewStoragePayment(f.chain, owner, price, 1, l.ID, l.Weights())
	if err != nil {
		t.Fatal(err)
	}
	if err := otherEngine.Register(otherLease, payment); err == nil {
		t.Fatal("payment from a different genesis entered the funded lease queue")
	}
	otherPayment, err := ledger.NewStoragePayment(otherChain, owner, price, 1, l.ID, l.Weights())
	if err != nil {
		t.Fatal(err)
	}
	if err := otherEngine.Register(l, otherPayment); err == nil {
		t.Fatal("lease from a different genesis was paired with local payment")
	}
	if err := otherEngine.Register(otherLease, otherPayment); err != nil {
		t.Fatalf("correctly scoped lease/payment rejected: %v", err)
	}
	// Even an authenticated coordinator snapshot from the same validator cannot
	// introduce a lease from a different genesis during a restart.
	if err := f.engine.RegisterTrustedBootstrap(l); err != nil {
		t.Fatal(err)
	}
	otherCfg.StatePath = f.cfg.StatePath
	if _, err := New(otherCfg); err == nil {
		t.Fatal("coordinator snapshot crossed genesis with a reused chain label")
	}
}

func TestVerifiedHourlyRewardsAndNoDoubleSettlement(t *testing.T) {
	f := newRewardFixture(t)
	if f.cfg.Ledger.Snapshot().Minted != 0 {
		t.Fatal("devnet genesis is not zero-supply")
	}
	l := f.bootstrap(t)
	if f.cfg.Ledger.Snapshot().Minted != 0 {
		t.Fatal("registering capacity minted coins before proofs")
	}
	r := f.tick(t, 0)
	if r.VerifiedBytes != 3*uint64(l.Assignments[0].Size) || r.FailedAssignments != 0 || r.BlockHash == "" {
		t.Fatal("valid proofs were not counted")
	}
	var total ledger.Amount
	min, max := ledger.MaxSupply, ledger.Amount(0)
	for _, h := range f.hosts[:3] {
		v := f.cfg.Ledger.Balance(h.wallet.Address())
		total += v
		if v < min {
			min = v
		}
		if v > max {
			max = v
		}
	}
	if total != ledger.HourlyEmission(0) || max-min > 1 {
		t.Fatal("equal verified bytes received unequal emission")
	}
	before := f.cfg.Ledger.Snapshot()
	if _, err := f.engine.Tick(context.Background(), time.Unix(ledger.SecondsPerSlot, 0)); err == nil {
		t.Fatal("same slot paid twice")
	}
	if !reflect.DeepEqual(before, f.cfg.Ledger.Snapshot()) {
		t.Fatal("duplicate settlement changed balances")
	}
}

func TestOfflineAndInvalidProofPauseWithoutSlashing(t *testing.T) {
	f := newRewardFixture(t)
	f.bootstrap(t)
	f.tick(t, 0)
	for i, mode := range []string{"offline", "timeout", "tamper", "wrong-index", "wrong-size"} {
		f.fake.setFailure(f.hosts[0].peer, mode)
		before := f.cfg.Ledger.Balance(f.hosts[0].wallet.Address())
		minted := f.cfg.Ledger.Snapshot().Minted
		r := f.tick(t, uint64(i+1))
		if r.FailedAssignments != 1 {
			t.Fatalf("%s did not fail proof verification", mode)
		}
		if f.cfg.Ledger.Balance(f.hosts[0].wallet.Address()) != before {
			t.Fatalf("%s rewarded or slashed failed host", mode)
		}
		if f.cfg.Ledger.Snapshot().Minted != minted+ledger.HourlyEmission(uint64(i+1)) {
			t.Fatal("online host budget changed")
		}
	}
	f.fake.setFailure(f.hosts[0].peer, "")
	before := f.cfg.Ledger.Balance(f.hosts[0].wallet.Address())
	f.tick(t, 6)
	if f.cfg.Ledger.Balance(f.hosts[0].wallet.Address()) <= before {
		t.Fatal("reconnected host did not resume rewards")
	}
}

func TestAllOfflineDoesNotIssueCoins(t *testing.T) {
	f := newRewardFixture(t)
	f.bootstrap(t)
	for _, h := range f.hosts {
		f.fake.setFailure(h.peer, "offline")
	}
	r := f.tick(t, 0)
	if r.VerifiedBytes != 0 || f.cfg.Ledger.Snapshot().Minted != 0 || f.cfg.Ledger.Snapshot().RewardedSlots != 0 {
		t.Fatal("unverified capacity received emission")
	}
}

func TestStoragePaymentDeferredThenExactFees(t *testing.T) {
	f := newRewardFixture(t)
	f.bootstrap(t)
	f.tick(t, 0)
	payer := f.hosts[0].wallet
	l := f.lease(t, payer, 10000, f.hosts[:3])
	price, err := MonthlyPrice(l.LogicalBytes)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := ledger.NewStoragePayment(f.chain, payer, price, 1, l.ID, l.Weights())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Submit(tx); err == nil {
		t.Fatal("storage payment accepted without associated lease")
	}
	if err := f.engine.Register(l, tx); err != nil {
		t.Fatal(err)
	}
	f.fake.setFailure(f.hosts[1].peer, "offline")
	r := f.tick(t, 1)
	if r.SettledTransactions != 0 || f.engine.Pending() != 1 || f.cfg.Ledger.Nonce(payer.Address()) != 0 {
		t.Fatal("unverified paid lease charged client")
	}
	f.fake.setFailure(f.hosts[1].peer, "")
	r = f.tick(t, 2)
	if r.SettledTransactions != 1 || f.engine.Pending() != 0 || f.cfg.Ledger.Nonce(payer.Address()) != 1 {
		t.Fatal("verified storage fee not settled")
	}
	state := f.cfg.Ledger.Snapshot()
	if price != 5 || state.Burned != 0 || state.FeeBurnCarry != 50 {
		t.Fatal("storage fee burn accounting incorrect")
	}
	var hostsTotal ledger.Amount
	for _, h := range f.hosts[:3] {
		hostsTotal += f.cfg.Ledger.Balance(h.wallet.Address())
	}
	// The host accounts include the payer. The fractional burn on this small
	// payment carries into the next payment.
	if hostsTotal != state.Minted || state.Circulating != state.Minted {
		t.Fatal("storage payment broke supply conservation")
	}
}

func TestPendingQueueDurableAcrossRestart(t *testing.T) {
	f := newRewardFixture(t)
	f.bootstrap(t)
	f.tick(t, 0)
	l := f.lease(t, f.hosts[0].wallet, 10000, f.hosts[:3])
	price, _ := MonthlyPrice(l.LogicalBytes)
	tx, err := ledger.NewStoragePayment(f.chain, f.hosts[0].wallet, price, 1, l.ID, l.Weights())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Register(l, tx); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(f.cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	if json.Valid(data) {
		t.Fatal("coordinator private state persisted as plaintext")
	}
	reloaded, err := ledger.Load(f.cfg.LedgerPath, f.chain)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.Ledger = reloaded
	f.engine, err = New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if f.engine.Pending() != 1 {
		t.Fatal("pending transaction lost on restart")
	}
	f.tick(t, 1)
	reloaded, err = ledger.Load(f.cfg.LedgerPath, f.chain)
	if err != nil {
		t.Fatal(err)
	}
	f.cfg.Ledger = reloaded
	f.engine, err = New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if f.engine.Pending() != 0 || reloaded.Nonce(tx.Sender()) != 1 {
		t.Fatal("settled transaction resurrected after restart")
	}
	before := reloaded.Snapshot()
	if _, err := f.engine.Tick(context.Background(), time.Unix(2*ledger.SecondsPerSlot, 0)); err == nil {
		t.Fatal("restart enabled double reward")
	}
	if !reflect.DeepEqual(before, reloaded.Snapshot()) {
		t.Fatal("restart changed settled state")
	}
}

func TestProportionalBytesAndDedupAcrossLeases(t *testing.T) {
	f := newRewardFixture(t)
	first := f.lease(t, f.hosts[0].wallet, 4080, f.hosts[:3])
	if err := f.engine.RegisterTrustedBootstrap(first); err != nil {
		t.Fatal(err)
	}
	second := f.lease(t, f.hosts[0].wallet, 8176, []rewardHost{f.hosts[0], f.hosts[1], f.hosts[3]})
	if err := f.engine.RegisterTrustedBootstrap(second); err != nil {
		t.Fatal(err)
	}
	// A second signed lease for exactly the same peer/hash cannot count those
	// bytes twice, even though it has a fresh lease ID.
	duplicate := cloneLeaseForTest(first)
	id := make([]byte, 32)
	rand.Read(id)
	duplicate.ID = hex.EncodeToString(id)
	if err := duplicate.Sign(f.chain, f.hosts[0].wallet); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.RegisterTrustedBootstrap(duplicate); err != nil {
		t.Fatal(err)
	}
	r := f.tick(t, 0)
	if r.VerifiedBytes != 3*(4096+8192) {
		t.Fatal("duplicated lease inflated verified capacity")
	}
	a := f.cfg.Ledger.Balance(f.hosts[0].wallet.Address())
	b := f.cfg.Ledger.Balance(f.hosts[1].wallet.Address())
	c := f.cfg.Ledger.Balance(f.hosts[2].wallet.Address())
	d := f.cfg.Ledger.Balance(f.hosts[3].wallet.Address())
	if difference(a, b) > 1 || difference(a, 3*c) > 3 || difference(d, 2*c) > 2 {
		t.Fatal("emission not proportional to distinct verified bytes")
	}
	if a+b+c+d != ledger.HourlyEmission(0) {
		t.Fatal("proportional allocation lost atoms")
	}
}

func difference(a, b ledger.Amount) ledger.Amount {
	if a > b {
		return a - b
	}
	return b - a
}

func TestLeaseAndQueueRejectUnsignedOrUnfundedInput(t *testing.T) {
	f := newRewardFixture(t)
	l := f.lease(t, f.hosts[0].wallet, 10000, f.hosts[:3])
	price, _ := MonthlyPrice(l.LogicalBytes)
	tx, err := ledger.NewStoragePayment(f.chain, f.hosts[0].wallet, price, 1, l.ID, l.Weights())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Register(l, tx); err == nil {
		t.Fatal("zero-balance client bought storage")
	}
	if f.engine.Pending() != 0 || len(f.engine.state.Leases) != 0 {
		t.Fatal("failed register retained state")
	}
	f.bootstrap(t)
	f.tick(t, 0)
	bad := tx
	bad.Amount++
	if err := f.engine.Register(l, bad); err == nil {
		t.Fatal("payment amount mismatch accepted")
	}
	badLease := cloneLeaseForTest(l)
	badLease.Signature[0] ^= 1
	if err := f.engine.Register(badLease, tx); err == nil {
		t.Fatal("unsigned lease accepted")
	}
	transfer, err := ledger.NewTransfer(f.chain, f.hosts[0].wallet, f.hosts[3].wallet.Address(), 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Submit(transfer); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Submit(transfer); err != nil {
		t.Fatal("identical pending transfer should be idempotent", err)
	}
	if f.engine.Pending() != 1 {
		t.Fatal("repeated submit duplicated pending transaction")
	}
}

func TestCoordinatorRequiresPinnedValidator(t *testing.T) {
	f := newRewardFixture(t)
	cfg := f.cfg
	cfg.Signer = randomWallet(t)
	if _, err := New(cfg); err == nil {
		t.Fatal("wrong validator wallet accepted")
	}
	if _, ok := LatestCompletedSlot(f.chain, time.Unix(ledger.SecondsPerSlot-1, 0)); ok {
		t.Fatal("unfinished slot eligible")
	}
	if slot, ok := LatestCompletedSlot(f.chain, time.Unix(ledger.SecondsPerSlot, 0)); !ok || slot != 0 {
		t.Fatal("first completed slot wrong")
	}
}

func TestExpiredPendingLeaseReleasesSenderNonce(t *testing.T) {
	f := newRewardFixture(t)
	f.bootstrap(t)
	f.tick(t, 0)
	clock := time.Unix(0, 0)
	f.engine.cfg.Now = func() time.Time { return clock }
	l := f.lease(t, f.hosts[0].wallet, 10000, f.hosts[:3])
	l.EndSlot = 1
	if err := l.Sign(f.chain, f.hosts[0].wallet); err != nil {
		t.Fatal(err)
	}
	price, _ := MonthlyPrice(l.LogicalBytes)
	tx, err := ledger.NewStoragePayment(f.chain, f.hosts[0].wallet, price, 1, l.ID, l.Weights())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Register(l, tx); err != nil {
		t.Fatal(err)
	}
	clock = time.Unix(ledger.SecondsPerSlot, 0)
	transfer, err := ledger.NewTransfer(f.chain, f.hosts[0].wallet, f.hosts[3].wallet.Address(), 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Submit(transfer); err != nil {
		t.Fatal("expired storage payment left nonce locked", err)
	}
	if f.engine.Pending() != 1 {
		t.Fatal("expired pending transaction retained")
	}
	if err := f.engine.Register(l, tx); err == nil {
		t.Fatal("expired lease registered")
	}
	if f.cfg.Ledger.Nonce(tx.Sender()) != 0 {
		t.Fatal("expiry charged client")
	}
}

func TestPaidLeaseRepairRevisionRoutesFutureRewards(t *testing.T) {
	f := newRewardFixture(t)
	bootstrap := f.lease(t, f.hosts[0].wallet, 10000, f.hosts[:3])
	bootstrap.EndSlot = 1
	if err := bootstrap.Sign(f.chain, f.hosts[0].wallet); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.RegisterTrustedBootstrap(bootstrap); err != nil {
		t.Fatal(err)
	}
	f.tick(t, 0)
	l := f.lease(t, f.hosts[0].wallet, 10000, f.hosts[:3])
	l.StartSlot = 1
	l.EndSlot = 1 + MonthSlots
	if err := l.Sign(f.chain, f.hosts[0].wallet); err != nil {
		t.Fatal(err)
	}
	price, _ := MonthlyPrice(l.LogicalBytes)
	tx, err := ledger.NewStoragePayment(f.chain, f.hosts[0].wallet, price, 1, l.ID, l.Weights())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Register(l, tx); err != nil {
		t.Fatal(err)
	}
	revised := cloneLeaseForTest(l)
	revised.Revision = 1
	replacement := &revised.Assignments[2]
	source := f.fake.data[replacement.PeerID+"/"+replacement.Hash]
	replacement.PeerID = f.hosts[3].peer
	replacement.Address = f.hosts[3].wallet.Address()
	f.fake.put(replacement.PeerID, replacement.Hash, source)
	if err := revised.Sign(f.chain, f.hosts[0].wallet); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Revise(revised); err == nil {
		t.Fatal("pending unpaid lease revised")
	}
	f.tick(t, 1)
	bad := cloneLeaseForTest(revised)
	bad.EndSlot--
	if err := bad.Sign(f.chain, f.hosts[0].wallet); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Revise(bad); err == nil {
		t.Fatal("revision changed paid duration")
	}
	bad = cloneLeaseForTest(revised)
	if err := bad.Sign(f.chain, f.hosts[1].wallet); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Revise(bad); err == nil {
		t.Fatal("different owner revised lease")
	}
	if err := f.engine.Revise(revised); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Revise(revised); err != nil {
		t.Fatal("identical repair retry was not idempotent", err)
	}
	oldBalance := f.cfg.Ledger.Balance(f.hosts[2].wallet.Address())
	newBalance := f.cfg.Ledger.Balance(f.hosts[3].wallet.Address())
	f.tick(t, 2)
	if f.cfg.Ledger.Balance(f.hosts[2].wallet.Address()) != oldBalance {
		t.Fatal("replaced host still rewarded")
	}
	if f.cfg.Ledger.Balance(f.hosts[3].wallet.Address()) <= newBalance {
		t.Fatal("replacement host did not earn future proof reward")
	}
}

func TestRetainedInputsDoNotAliasCallerSlices(t *testing.T) {
	f := newRewardFixture(t)
	f.bootstrap(t)
	f.tick(t, 0)
	l := f.lease(t, f.hosts[0].wallet, 10000, f.hosts[:3])
	price, _ := MonthlyPrice(l.LogicalBytes)
	tx, err := ledger.NewStoragePayment(f.chain, f.hosts[0].wallet, price, 1, l.ID, l.Weights())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Register(l, tx); err != nil {
		t.Fatal(err)
	}
	// Mutate every caller-owned slice retained by a naive shallow copy.
	l.Assignments[0].Hash = ""
	l.OwnerPublicKey[0] ^= 1
	l.Signature[0] ^= 1
	tx.Hosts[0].Bytes++
	tx.PublicKey[0] ^= 1
	tx.Signature[0] ^= 1
	r := f.tick(t, 1)
	if r.SettledTransactions != 1 || f.cfg.Ledger.Nonce(f.hosts[0].wallet.Address()) != 1 {
		t.Fatal("caller mutated a retained lease or transaction")
	}
	transfer, err := ledger.NewTransfer(f.chain, f.hosts[0].wallet, f.hosts[3].wallet.Address(), 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Submit(transfer); err != nil {
		t.Fatal(err)
	}
	transfer.PublicKey[0] ^= 1
	transfer.Signature[0] ^= 1
	if r := f.tick(t, 2); r.SettledTransactions != 1 {
		t.Fatal("caller mutated a retained transfer")
	}
}

func TestExpiredLeasesKeepFinalRewardThenReleaseCapacity(t *testing.T) {
	f := newRewardFixture(t)
	clock := time.Unix(0, 0)
	f.engine.cfg.Now = func() time.Time { return clock }
	l := f.lease(t, f.hosts[0].wallet, 10000, f.hosts[:3])
	l.EndSlot = 1
	if err := l.Sign(f.chain, f.hosts[0].wallet); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.RegisterTrustedBootstrap(l); err != nil {
		t.Fatal(err)
	}
	clock = time.Unix(ledger.SecondsPerSlot, 0)
	r := f.tick(t, 0)
	if r.VerifiedBytes == 0 || f.cfg.Ledger.Snapshot().Minted != ledger.HourlyEmission(0) {
		t.Fatal("expiry removed lease before its last valid proof round")
	}
	if len(f.engine.state.Leases) != 0 {
		t.Fatal("expired lease still consumes coordinator capacity")
	}
	newLease := f.lease(t, f.hosts[0].wallet, 10000, f.hosts[:3])
	newLease.StartSlot = 1
	newLease.EndSlot = 2
	if err := newLease.Sign(f.chain, f.hosts[0].wallet); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.RegisterTrustedBootstrap(newLease); err != nil {
		t.Fatal("expired lease prevented new registration", err)
	}
	clock = time.Unix(3*ledger.SecondsPerSlot, 0)
	f.engine.pruneSettled()
	if len(f.engine.state.Leases) != 0 {
		t.Fatal("long-expired lease survived cleanup")
	}
}

func TestReviseRequiresPaidOrExplicitlyTrustedLease(t *testing.T) {
	f := newRewardFixture(t)
	l := f.lease(t, f.hosts[0].wallet, 10000, f.hosts[:3])
	// Model an abandoned registered lease whose queued payment has disappeared.
	// Merely knowing the lease and signing with its owner does not prove payment.
	f.engine.state.Leases = append(f.engine.state.Leases, leaseEntry{Lease: cloneLeaseForTest(l)})
	revision := cloneLeaseForTest(l)
	revision.Revision = 1
	if err := revision.Sign(f.chain, f.hosts[0].wallet); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Revise(revision); err == nil {
		t.Fatal("unpaid orphan lease revised")
	}
	f.engine.state.Leases[0].TrustedBootstrap = true
	if err := f.engine.Revise(revision); err != nil {
		t.Fatal("explicitly trusted simulation lease could not be revised", err)
	}
}

func TestRejectDuplicatePersistedLeaseIDsAndPendingSenders(t *testing.T) {
	t.Run("lease IDs", func(t *testing.T) {
		f := newRewardFixture(t)
		l := f.bootstrap(t)
		f.engine.state.Leases = append(f.engine.state.Leases, leaseEntry{Lease: cloneLeaseForTest(l), TrustedBootstrap: true})
		if err := f.engine.save(); err != nil {
			t.Fatal(err)
		}
		if _, err := New(f.cfg); err == nil {
			t.Fatal("duplicate saved lease IDs accepted")
		}
	})
	t.Run("pending sender", func(t *testing.T) {
		f := newRewardFixture(t)
		f.bootstrap(t)
		f.tick(t, 0)
		tx, err := ledger.NewTransfer(f.chain, f.hosts[0].wallet, f.hosts[3].wallet.Address(), 1, 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.engine.Submit(tx); err != nil {
			t.Fatal(err)
		}
		f.engine.state.Pending = append(f.engine.state.Pending, tx)
		if err := f.engine.save(); err != nil {
			t.Fatal(err)
		}
		if _, err := New(f.cfg); err == nil {
			t.Fatal("duplicate saved pending sender accepted")
		}
	})
}

func TestRegistrationLostAcknowledgementAndFreshNonceRetry(t *testing.T) {
	f := newRewardFixture(t)
	f.bootstrap(t)
	f.tick(t, 0)
	l := f.lease(t, f.hosts[0].wallet, 10000, f.hosts[:3])
	price, _ := MonthlyPrice(l.LogicalBytes)
	tx, err := ledger.NewStoragePayment(f.chain, f.hosts[0].wallet, price, 1, l.ID, l.Weights())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Register(l, tx); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Register(l, tx); err != nil {
		t.Fatal("lost registration acknowledgement cannot be retried", err)
	}
	if f.engine.Pending() != 1 || len(f.engine.state.Leases) != 2 {
		t.Fatal("retry duplicated retained transaction or lease")
	}
	changed := cloneLeaseForTest(l)
	changed.EndSlot--
	if err := changed.Sign(f.chain, f.hosts[0].wallet); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Register(changed, tx); err == nil {
		t.Fatal("different signed content reused registered lease ID")
	}
	// An independently confirmed transfer consumes the original nonce. The
	// unpaid immutable lease can be paired with a fresh explicitly signed fee.
	other, err := ledger.NewTransfer(f.chain, f.hosts[0].wallet, f.hosts[3].wallet.Address(), 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := f.cfg.Ledger.MakeBlock(1, []ledger.Transaction{other}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Sign(f.validator); err != nil {
		t.Fatal(err)
	}
	if err := f.cfg.Ledger.ApplyBlockAndSave(b, time.Unix(2*ledger.SecondsPerSlot, 0), f.cfg.LedgerPath); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Register(l, tx); err == nil {
		t.Fatal("spent old payment nonce accepted")
	}
	fresh, err := ledger.NewStoragePayment(f.chain, f.hosts[0].wallet, price, 2, l.ID, l.Weights())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.Register(l, fresh); err != nil {
		t.Fatal("fresh payer-approved nonce cannot retry unpaid lease", err)
	}
	if f.engine.Pending() != 1 || len(f.engine.state.Leases) != 2 {
		t.Fatal("fresh retry duplicated records")
	}
	if r := f.tick(t, 2); r.SettledTransactions != 1 {
		t.Fatal("retried storage payment did not settle")
	}
	if err := f.engine.Register(l, fresh); err == nil {
		t.Fatal("already-paid lease accepted another payment")
	}
}

func TestTrustedBootstrapExactRetryIsIdempotent(t *testing.T) {
	f := newRewardFixture(t)
	l := f.bootstrap(t)
	if err := f.engine.RegisterTrustedBootstrap(l); err != nil {
		t.Fatal("exact trusted registration retry failed", err)
	}
	if len(f.engine.state.Leases) != 1 || f.cfg.Ledger.Snapshot().Minted != 0 {
		t.Fatal("trusted retry duplicated demand or minted coins")
	}
	changed := cloneLeaseForTest(l)
	changed.EndSlot--
	if err := changed.Sign(f.chain, f.hosts[0].wallet); err != nil {
		t.Fatal(err)
	}
	if err := f.engine.RegisterTrustedBootstrap(changed); err == nil {
		t.Fatal("conflicting trusted lease reused an ID")
	}
}

func TestEmptyProofHoursExpireWithoutBacklog(t *testing.T) {
	f := newRewardFixture(t)
	f.bootstrap(t)
	for _, h := range f.hosts {
		f.fake.setFailure(h.peer, "offline")
	}
	f.tick(t, 0)
	f.tick(t, 4)
	if s := f.cfg.Ledger.Snapshot(); s.Minted != 0 || s.RewardedSlots != 0 {
		t.Fatal("unverified hours advanced monetary protocol time")
	}
	for _, h := range f.hosts {
		f.fake.setFailure(h.peer, "")
	}
	f.tick(t, 5)
	s := f.cfg.Ledger.Snapshot()
	if s.Minted != ledger.HourlyEmission(5) || s.RewardedSlots != 1 {
		t.Fatal("reconnection received a backlog or skipped emission budget")
	}
	b, ok := f.cfg.Ledger.BlockAt(3)
	if !ok || b.Slot != 5 || b.RewardIndex != 0 {
		t.Fatal("wall time and reward index were conflated")
	}
	payouts, ok := f.cfg.Ledger.PayoutsAt(3)
	if !ok {
		t.Fatal("missing host payout record")
	}
	var paid ledger.Amount
	for _, h := range f.hosts {
		paid += payouts[h.wallet.Address()]
	}
	if paid != ledger.HourlyEmission(5) {
		t.Fatal("verified hosts did not receive the full hourly emission")
	}
}

func TestConcurrentWelcomeClaimsMintOnce(t *testing.T) {
	f := newRewardFixture(t)
	address := f.hosts[0].wallet.Address()
	start := make(chan struct{})
	results := make(chan error, 12)
	for i := 0; i < cap(results); i++ {
		go func() {
			<-start
			results <- f.engine.ClaimWelcome(address)
		}()
	}
	close(start)
	for i := 0; i < cap(results); i++ {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if f.cfg.Ledger.Height() != 1 || f.cfg.Ledger.Snapshot().WelcomeIssued != ledger.WelcomeAmount || f.cfg.Ledger.Balance(address) != ledger.WelcomeAmount {
		t.Fatal("concurrent claims issued the welcome grant more than once")
	}
	reopened, err := ledger.LoadAt(f.cfg.LedgerPath, f.chain, f.cfg.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !reopened.WelcomeClaimed(address) || reopened.Balance(address) != ledger.WelcomeAmount {
		t.Fatal("welcome claim did not survive a restart")
	}
}
