package ledger

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/wallet"
)

func testWallet(t *testing.T) *wallet.Wallet {
	t.Helper()
	w, err := wallet.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return w
}

type fixture struct {
	ledger                          *Ledger
	validator, host, other, bystander *wallet.Wallet
	cfg                             Config
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	f := fixture{validator: testWallet(t), host: testWallet(t), other: testWallet(t), bystander: testWallet(t)}
	f.cfg = Config{ChainID: "ibr-unit-test-v2", GenesisTime: 0, ValidatorPublicKey: f.validator.PublicKey()}
	var err error
	f.ledger, err = New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func (f fixture) block(t *testing.T, slot uint64, txs []Transaction, hosts []HostWeight) Block {
	t.Helper()
	b, err := f.ledger.MakeBlock(slot, txs, hosts)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Sign(f.validator); err != nil {
		t.Fatal(err)
	}
	return b
}
func (f fixture) fund(t *testing.T) {
	t.Helper()
	b := f.block(t, 0, nil, []HostWeight{{f.host.Address(), 4 * 1024 * 1024}})
	if err := f.ledger.ApplyBlock(b, time.Unix(SecondsPerSlot, 0)); err != nil {
		t.Fatal(err)
	}
}

func TestZeroPremineAndSignedBlock(t *testing.T) {
	f := newFixture(t)
	s := f.ledger.Snapshot()
	if s.Minted != 0 || s.Circulating != 0 || len(s.Accounts) != 0 || s.Height != 0 {
		t.Fatal("genesis has premine")
	}
	b := f.block(t, 0, nil, []HostWeight{{f.host.Address(), 1234}})
	if err := f.ledger.ApplyBlock(b, time.Unix(SecondsPerSlot-1, 0)); err == nil {
		t.Fatal("unfinished slot accepted")
	}
	bad := cloneBlock(b)
	bad.Signature[0] ^= 1
	if err := f.ledger.ApplyBlock(bad, time.Unix(SecondsPerSlot, 0)); err == nil {
		t.Fatal("bad validator signature accepted")
	}
	if err := b.Sign(f.other); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.ApplyBlock(b, time.Unix(SecondsPerSlot, 0)); err == nil {
		t.Fatal("unconfigured validator minted coins")
	}
	if err := b.Sign(f.validator); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.ApplyBlock(b, time.Unix(SecondsPerSlot, 0)); err != nil {
		t.Fatal(err)
	}
	if f.ledger.Balance(f.host.Address()) != HourlyEmission(0) || f.ledger.Balance(f.bystander.Address()) != 0 || f.ledger.Snapshot().Minted != HourlyEmission(0) {
		t.Fatal("wrong hourly credit")
	}
	if err := f.ledger.ApplyBlock(b, time.Unix(SecondsPerSlot*2, 0)); err == nil {
		t.Fatal("block replay accepted")
	}
}

func TestTransferSigningReplayAndDomain(t *testing.T) {
	f := newFixture(t)
	f.fund(t)
	tx, err := NewTransfer(f.cfg, f.host, f.other.Address(), AtomsPerIBR, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Verify(f.cfg); err != nil {
		t.Fatal(err)
	}
	different := f.cfg
	different.ChainID = "different-network"
	if err := tx.Verify(different); err == nil {
		t.Fatal("cross-chain replay accepted")
	}
	modified := cloneTransaction(tx)
	modified.Amount++
	if err := modified.Verify(f.cfg); err == nil {
		t.Fatal("modified transaction verified")
	}
	b := f.block(t, 1, []Transaction{tx}, nil)
	if err := f.ledger.ApplyBlock(b, time.Unix(SecondsPerSlot*2, 0)); err != nil {
		t.Fatal(err)
	}
	if f.ledger.Balance(f.other.Address()) != AtomsPerIBR || f.ledger.Nonce(f.host.Address()) != 1 {
		t.Fatal("transfer not applied")
	}
	replay := f.block(t, 2, []Transaction{tx}, nil)
	before := f.ledger.Snapshot()
	if err := f.ledger.ApplyBlock(replay, time.Unix(SecondsPerSlot*3, 0)); err == nil {
		t.Fatal("nonce replay accepted")
	}
	if !reflect.DeepEqual(before, f.ledger.Snapshot()) {
		t.Fatal("rejected replay mutated state")
	}
}

func TestTransactionsBindExactGenesisEvenWithReusedChainID(t *testing.T) {
	f := newFixture(t)
	f.fund(t)
	other := f
	other.validator = testWallet(t)
	other.cfg.ValidatorPublicKey = other.validator.PublicKey()
	var err error
	other.ledger, err = New(other.cfg)
	if err != nil {
		t.Fatal(err)
	}
	other.fund(t)
	if f.cfg.ChainID != other.cfg.ChainID || GenesisID(f.cfg) == GenesisID(other.cfg) {
		t.Fatal("test requires equal labels and different canonical genesis IDs")
	}
	transfer, err := NewTransfer(f.cfg, f.host, f.other.Address(), AtomsPerIBR, 1)
	if err != nil {
		t.Fatal(err)
	}
	fee, err := NewStoragePayment(f.cfg, f.host, 100, 1, strings.Repeat("a", 64), []HostWeight{{f.other.Address(), 1}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tx := range []Transaction{transfer, fee} {
		t.Run(tx.Kind, func(t *testing.T) {
			if tx.GenesisID != GenesisID(f.cfg) || tx.Verify(f.cfg) != nil {
				t.Fatal("constructor failed to bind the configured genesis")
			}
			if err := tx.Verify(other.cfg); err == nil {
				t.Fatal("transaction replayed into a different genesis with the same chain label")
			}
			before := other.ledger.Snapshot()
			candidate := other.block(t, 1, []Transaction{tx}, nil)
			if err := other.ledger.ApplyBlock(candidate, time.Unix(2*SecondsPerSlot, 0)); err == nil {
				t.Fatal("validator-signed block admitted cross-genesis transaction")
			}
			if !reflect.DeepEqual(before, other.ledger.Snapshot()) {
				t.Fatal("cross-genesis rejection changed live state")
			}
			changed := cloneTransaction(tx)
			changed.GenesisID = GenesisID(other.cfg)
			if err := changed.Verify(other.cfg); err == nil {
				t.Fatal("genesis field was not covered by owner signature")
			}
			if err := changed.Sign(f.host); err != nil || changed.Verify(other.cfg) != nil {
				t.Fatal("owner could not explicitly sign a separate transaction for another genesis")
			}
			if changed.ID() == tx.ID() {
				t.Fatal("transaction identity omitted its genesis binding")
			}
		})
	}
	for _, invalid := range []string{"", "ab", strings.Repeat("A", 64), strings.Repeat("g", 64)} {
		bad := cloneTransaction(transfer)
		bad.GenesisID = invalid
		if err := bad.Sign(f.host); err == nil {
			t.Fatalf("signed noncanonical genesis ID %q", invalid)
		}
	}
	valid := f.block(t, 1, []Transaction{transfer}, nil)
	if err := f.ledger.ApplyBlock(valid, time.Unix(2*SecondsPerSlot, 0)); err != nil {
		t.Fatalf("correct-genesis transfer failed: %v", err)
	}
}

func TestAtomicRollbackAfterPartiallyValidBlock(t *testing.T) {
	f := newFixture(t)
	f.fund(t)
	good, err := NewTransfer(f.cfg, f.host, f.other.Address(), AtomsPerIBR, 1)
	if err != nil {
		t.Fatal(err)
	}
	bad, err := NewTransfer(f.cfg, f.host, f.other.Address(), MaxSupply, 2)
	if err != nil {
		t.Fatal(err)
	}
	b := f.block(t, 1, []Transaction{good, bad}, nil)
	before := f.ledger.Snapshot()
	if err := f.ledger.ApplyBlock(b, time.Unix(SecondsPerSlot*2, 0)); err == nil {
		t.Fatal("overspend accepted")
	}
	if !reflect.DeepEqual(before, f.ledger.Snapshot()) {
		t.Fatal("valid first transaction leaked through rollback")
	}
}

func TestStorageFeeSettlementAndConservation(t *testing.T) {
	f := newFixture(t)
	f.fund(t)
	host2 := testWallet(t)
	bystanderBefore := f.ledger.Balance(f.bystander.Address())
	fee := 100 * AtomsPerIBR
	tx, err := NewStoragePayment(f.cfg, f.host, fee, 1, string(bytes.Repeat([]byte{'a'}, 64)), []HostWeight{{f.other.Address(), 1}, {host2.Address(), 3}})
	if err != nil {
		t.Fatal(err)
	}
	b := f.block(t, 1, []Transaction{tx}, nil)
	if err := f.ledger.ApplyBlock(b, time.Unix(SecondsPerSlot*2, 0)); err != nil {
		t.Fatal(err)
	}
	if f.ledger.Balance(f.other.Address()) != 90*AtomsPerIBR/4 || f.ledger.Balance(host2.Address()) != 270*AtomsPerIBR/4 {
		t.Fatal("wrong proportional host fees")
	}
	if f.ledger.Balance(f.bystander.Address()) != bystanderBefore {
		t.Fatal("uninvolved wallet received part of the fee")
	}
	s := f.ledger.Snapshot()
	if s.Burned != 10*AtomsPerIBR || s.Circulating != s.Minted-s.Burned {
		t.Fatal("burn/conservation failed")
	}
	if s.Minted != HourlyEmission(0) {
		t.Fatal("storage fee minted funds")
	}
}

func TestHostWeightsAndMutationDefenses(t *testing.T) {
	f := newFixture(t)
	weights := []HostWeight{{f.host.Address(), 1}, {f.other.Address(), 2}}
	b := f.block(t, 0, nil, weights)
	if err := f.ledger.ApplyBlock(b, time.Unix(SecondsPerSlot, 0)); err != nil {
		t.Fatal(err)
	}
	before := f.ledger.Snapshot()
	b.VerifiedHosts[0].Bytes = math.MaxUint64
	b.Signature[0] ^= 1
	returned := f.ledger.BlocksSince(0)
	returned[0].Signature[0] ^= 1
	returned[0].VerifiedHosts[0].Bytes = 0
	s := f.ledger.Snapshot()
	s.Accounts[f.host.Address()] = Account{Balance: MaxSupply}
	if !reflect.DeepEqual(before, f.ledger.Snapshot()) {
		t.Fatal("caller mutated internal ledger state")
	}
	if err := validateWeights([]HostWeight{{f.host.Address(), 1}, {f.host.Address(), 1}}, false); err == nil {
		t.Fatal("duplicate weight accepted")
	}
	if err := validateWeights([]HostWeight{{f.host.Address(), 0}}, false); err == nil {
		t.Fatal("zero weight accepted")
	}
	if err := validateWeights([]HostWeight{{f.host.Address(), math.MaxUint64}}, false); err == nil {
		t.Fatal("overflow weight accepted")
	}
}

func TestOfflinePausesAndSlotReplay(t *testing.T) {
	f := newFixture(t)
	f.fund(t)
	before := f.ledger.Balance(f.host.Address())
	b := f.block(t, 1, nil, nil)
	if err := f.ledger.ApplyBlock(b, time.Unix(SecondsPerSlot*2, 0)); err != nil {
		t.Fatal(err)
	}
	if f.ledger.Balance(f.host.Address()) != before || f.ledger.Snapshot().Minted != HourlyEmission(0) || f.ledger.Snapshot().RewardedSlots != 1 {
		t.Fatal("offline host was paid or slashed")
	}
	dup := f.block(t, 1, nil, []HostWeight{{f.host.Address(), 1}})
	if err := f.ledger.ApplyBlock(dup, time.Unix(SecondsPerSlot*3, 0)); err == nil {
		t.Fatal("same hourly slot settled twice")
	}
	resume := f.block(t, 3, nil, []HostWeight{{f.host.Address(), 1}})
	if resume.RewardIndex != 1 {
		t.Fatal("offline gaps advanced the reward index")
	}
	if err := f.ledger.ApplyBlock(resume, time.Unix(SecondsPerSlot*4, 0)); err != nil {
		t.Fatal(err)
	}
	if f.ledger.Balance(f.host.Address()) != before+HourlyEmission(3) || f.ledger.Snapshot().RewardedSlots != 2 {
		t.Fatal("offline gap retroactively rewarded")
	}
}

func TestSelfTransferAndNonceOverflow(t *testing.T) {
	f := newFixture(t)
	f.fund(t)
	before := f.ledger.Balance(f.host.Address())
	tx, err := NewTransfer(f.cfg, f.host, f.host.Address(), AtomsPerIBR, 1)
	if err != nil {
		t.Fatal(err)
	}
	b := f.block(t, 1, []Transaction{tx}, nil)
	if err := f.ledger.ApplyBlock(b, time.Unix(SecondsPerSlot*2, 0)); err != nil {
		t.Fatal(err)
	}
	if f.ledger.Balance(f.host.Address()) != before || f.ledger.Nonce(f.host.Address()) != 1 {
		t.Fatal("self-transfer violated conservation")
	}
	state := f.ledger.Snapshot()
	account := state.Accounts[f.host.Address()]
	account.Nonce = math.MaxUint64
	state.Accounts[f.host.Address()] = account
	if err := applyTransaction(&state, tx, nil); err == nil {
		t.Fatal("nonce overflow accepted")
	}
}

func TestPersistReplayAndAtomicWriteFailure(t *testing.T) {
	f := newFixture(t)
	f.fund(t)
	path := filepath.Join(t.TempDir(), "ledger.json")
	if err := f.ledger.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(loaded.Snapshot(), f.ledger.Snapshot()) {
		t.Fatal("replayed state changed")
	}
	b := f.block(t, 1, nil, []HostWeight{{f.host.Address(), 1}})
	before := f.ledger.Snapshot()
	if err := f.ledger.ApplyBlockAndSave(b, time.Unix(SecondsPerSlot*2, 0), filepath.Join(t.TempDir(), "missing", "ledger.json")); err == nil {
		t.Fatal("write failure not returned")
	}
	if !reflect.DeepEqual(before, f.ledger.Snapshot()) {
		t.Fatal("write failure mutated live state")
	}
	if err := f.ledger.ApplyBlockAndSave(b, time.Unix(SecondsPerSlot*2, 0), path); err != nil {
		t.Fatal(err)
	}
	loaded, err = Load(path, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Height() != 2 || loaded.Tip() != f.ledger.Tip() {
		t.Fatal("durable block missing")
	}
	if err := loaded.ApplyBlock(b, time.Unix(SecondsPerSlot*3, 0)); err == nil {
		t.Fatal("restart permitted duplicate rewards")
	}
	badCfg := f.cfg
	badCfg.ValidatorPublicKey = f.other.PublicKey()
	if _, err := Load(path, badCfg); err == nil {
		t.Fatal("disk changed genesis accepted")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var disk diskLedger
	if err := json.Unmarshal(data, &disk); err != nil {
		t.Fatal(err)
	}
	disk.Blocks[0].VerifiedHosts[0].Bytes++
	data, _ = json.Marshal(disk)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, f.cfg); err == nil {
		t.Fatal("tampered persisted chain accepted")
	}
}

func TestConsensusDeterminism(t *testing.T) {
	f := newFixture(t)
	weights := []HostWeight{{f.host.Address(), 3}, {f.other.Address(), 7}, {f.bystander.Address(), 9}}
	a, err := New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	b := f.block(t, 0, nil, weights)
	if err := f.ledger.ApplyBlock(b, time.Unix(SecondsPerSlot, 0)); err != nil {
		t.Fatal(err)
	}
	if err := a.ApplyBlock(b, time.Unix(SecondsPerSlot, 0)); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.ledger.Snapshot(), a.Snapshot()) {
		t.Fatal("same block yielded different state")
	}
	sort.Slice(weights, func(i, j int) bool { return weights[i].Address < weights[j].Address })
	if err := validateWeights(weights, false); err != nil {
		t.Fatal(err)
	}
}

func TestSupplyCapUsesLifetimeMintedNotCirculating(t *testing.T) {
	f := newFixture(t)
	// White-box adversarial state demonstrates the cap does not reopen after a
	// burn. It must remain closed even if adversarial internal state tries to
	// restart the reward clock while circulating supply is zero.
	f.ledger.state.Minted = MaxSupply
	f.ledger.state.Burned = MaxSupply
	f.ledger.state.Circulating = 0
	b := f.block(t, 0, nil, []HostWeight{{f.host.Address(), 1}})
	if err := f.ledger.ApplyBlock(b, time.Unix(SecondsPerSlot, 0)); err == nil {
		t.Fatal("burn reopened mint allowance")
	}
}

func TestBoundsAndInvalidGenesis(t *testing.T) {
	f := newFixture(t)
	cfg := f.cfg
	cfg.GenesisTime = 1
	if _, err := New(cfg); err == nil {
		t.Fatal("unaligned genesis accepted")
	}
	cfg = f.cfg
	cfg.ValidatorPublicKey = nil
	if _, err := New(cfg); err == nil {
		t.Fatal("missing validator accepted")
	}
	b := f.block(t, math.MaxUint64, nil, nil)
	if err := f.ledger.ApplyBlock(b, time.Now()); err == nil {
		t.Fatal("timestamp overflow accepted")
	}
	if _, err := NewTransfer(f.cfg, f.host, f.other.Address(), 0, 1); err == nil {
		t.Fatal("zero amount accepted")
	}
	if _, err := NewTransfer(f.cfg, f.host, f.other.Address(), Amount(math.MaxUint64), 1); err == nil {
		t.Fatal("oversized amount accepted")
	}
	if _, err := NewTransfer(f.cfg, f.host, f.other.Address(), 1, 0); err == nil {
		t.Fatal("zero nonce accepted")
	}
}

func TestOrdinaryTransfersAndAccountPrivileges(t *testing.T) {
	f := newFixture(t)
	f.fund(t)
	before := f.ledger.Snapshot()
	bystanderBalance := f.ledger.Balance(f.bystander.Address())
	tx, err := NewTransfer(f.cfg, f.host, f.other.Address(), 10*AtomsPerIBR, 1)
	if err != nil {
		t.Fatal(err)
	}
	b := f.block(t, 1, []Transaction{tx}, nil)
	if err := f.ledger.ApplyBlock(b, time.Unix(2*SecondsPerSlot, 0)); err != nil {
		t.Fatal(err)
	}
	after := f.ledger.Snapshot()
	if f.ledger.Balance(f.other.Address()) != 10*AtomsPerIBR || f.ledger.Balance(f.bystander.Address()) != bystanderBalance || after.Burned != before.Burned || after.FeeBurnCarry != before.FeeBurnCarry {
		t.Fatal("ordinary transfer was taxed or changed a carry")
	}
	if payouts, ok := f.ledger.PayoutsAt(2); !ok || len(payouts) != 0 {
		t.Fatal("ordinary transfer incorrectly reported as host earnings")
	}
	unauthorized := f.block(t, 2, nil, []HostWeight{{f.bystander.Address(), 1}})
	if err := unauthorized.Sign(f.bystander); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.ApplyBlock(unauthorized, time.Unix(3*SecondsPerSlot, 0)); err == nil {
		t.Fatal("public bystander recipient gained validator authority")
	}
	spend, err := NewTransfer(f.cfg, f.bystander, f.other.Address(), 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	unfunded := f.block(t, 2, []Transaction{spend}, nil)
	if err := f.ledger.ApplyBlock(unfunded, time.Unix(3*SecondsPerSlot, 0)); err == nil {
		t.Fatal("a wallet without a balance could spend funds")
	}
}

func TestTinyFeeCarriesPersistAndPayoutHistoryReplaysExactly(t *testing.T) {
	f := newFixture(t)
	f.fund(t)
	initialBystander := f.ledger.Balance(f.bystander.Address())
	path := filepath.Join(t.TempDir(), "ledger.json")
	for i := 0; i < 1000; i++ {
		tx, err := NewStoragePayment(f.cfg, f.host, 1, uint64(i+1), fmt.Sprintf("%064x", i+1), []HostWeight{{f.other.Address(), 1}})
		if err != nil {
			t.Fatal(err)
		}
		b := f.block(t, uint64(i+1), []Transaction{tx}, nil)
		if err := f.ledger.ApplyBlock(b, time.Unix(int64(i+2)*SecondsPerSlot, 0)); err != nil {
			t.Fatal(err)
		}
		if i == 122 {
			// Restart with nonzero fractional fee carries, not just at a clean
			// percentage boundary, and continue the same nonce/reward history.
			if err := f.ledger.Save(path); err != nil {
				t.Fatal(err)
			}
			loaded, err := Load(path, f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(loaded.Snapshot(), f.ledger.Snapshot()) {
				t.Fatal("restart lost fractional consensus state")
			}
			f.ledger = loaded
		}
	}
	s := f.ledger.Snapshot()
	if s.Burned != 100 || f.ledger.Balance(f.bystander.Address())-initialBystander != 0 || f.ledger.Balance(f.other.Address()) != 900 {
		t.Fatal("splitting 1000 one-atom fees changed 90/10 aggregate allocation")
	}
	if s.FeeBurnCarry != 0 || s.RewardedSlots != 1 {
		t.Fatal("fee/emission carry domains or reward clock mixed")
	}
	var loggedBystander, loggedHosts Amount
	for h := uint64(2); h <= f.ledger.Height(); h++ {
		p, ok := f.ledger.PayoutsAt(h)
		if !ok {
			t.Fatal("missing applied payout history")
		}
		loggedBystander += p[f.bystander.Address()]
		loggedHosts += p[f.other.Address()]
		p[f.bystander.Address()] = MaxSupply
	}
	if loggedBystander != 0 || loggedHosts != 900 {
		t.Fatal("payout history ignored cross-block carries")
	}
	if err := f.ledger.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path, f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	for h := uint64(1); h <= loaded.Height(); h++ {
		a, _ := loaded.PayoutsAt(h)
		b, _ := f.ledger.PayoutsAt(h)
		if !reflect.DeepEqual(a, b) {
			t.Fatal("payout history changed on replay or leaked mutable maps")
		}
	}
	if _, ok := loaded.PayoutsAt(0); ok {
		t.Fatal("nonexistent payout height accepted")
	}
}

func TestRewardCounterAnd150YearCeiling(t *testing.T) {
	f := newFixture(t)
	f.fund(t)
	b := f.block(t, 100, nil, []HostWeight{{f.host.Address(), 1}})
	if b.RewardIndex != 1 {
		t.Fatal("wall-clock gap changed reward index")
	}
	wrong := b
	wrong.RewardIndex = 100
	if err := wrong.Sign(f.validator); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.ApplyBlock(wrong, time.Unix(101*SecondsPerSlot, 0)); err == nil {
		t.Fatal("signed block skipped the verified reward counter")
	}
	if err := f.ledger.ApplyBlock(b, time.Unix(101*SecondsPerSlot, 0)); err != nil {
		t.Fatal(err)
	}
	if f.ledger.Snapshot().Minted != HourlyEmission(0)+HourlyEmission(100) {
		t.Fatal("offline gap received an emission backlog")
	}

	// Simulate the prefix before the last scheduled slot. Welcome budget is
	// deliberately not issued by this test; it cannot be spent as proof rewards.
	tail := newFixture(t)
	final := HourlyEmission(TerminalRewardSlots - 1)
	prefix := ProofBudget - final
	tail.ledger.state.Minted = prefix
	tail.ledger.state.Circulating = prefix
	tail.ledger.state.Accounts[tail.host.Address()] = Account{Balance: prefix}
	tail.ledger.state.RewardedSlots = TerminalRewardSlots - 1
	last := tail.block(t, TerminalRewardSlots-1, nil, []HostWeight{{tail.host.Address(), 1}})
	if err := tail.ledger.ApplyBlock(last, time.Unix(int64(TerminalRewardSlots)*SecondsPerSlot, 0)); err != nil {
		t.Fatal(err)
	}
	if tail.ledger.Snapshot().Minted != ProofBudget || tail.ledger.Balance(tail.bystander.Address()) != 0 {
		t.Fatal("final proof budget settlement")
	}
	extra := tail.block(t, TerminalRewardSlots, nil, []HostWeight{{tail.host.Address(), 1}})
	if err := tail.ledger.ApplyBlock(extra, time.Unix(int64(TerminalRewardSlots+1)*SecondsPerSlot, 0)); err != nil {
		t.Fatal(err)
	}
	if tail.ledger.Snapshot().Minted != ProofBudget {
		t.Fatal("post-term proof issuance")
	}

}

func TestGenesisDomainAndLegacyRejection(t *testing.T) {
	f := newFixture(t)
	if f.ledger.Tip() != GenesisID(f.cfg) {
		t.Fatal("network genesis ID does not commit canonical rules")
	}
	changed := f.cfg
	changed.ValidatorPublicKey = f.other.PublicKey()
	if GenesisID(changed) == GenesisID(f.cfg) {
		t.Fatal("validator key not committed in genesis")
	}
	b := f.block(t, 0, nil, []HostWeight{{f.host.Address(), 1}})
	other, err := New(changed)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.ApplyBlock(b, time.Unix(SecondsPerSlot, 0)); err == nil {
		t.Fatal("block crossed genesis domains")
	}
	old := b
	old.Version = 5
	if err := old.Sign(f.validator); err == nil {
		t.Fatal("legacy block version silently accepted")
	}
	tx, err := NewTransfer(f.cfg, f.host, f.other.Address(), 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	tx.Version = 5
	if err := tx.Verify(f.cfg); err == nil {
		t.Fatal("legacy transaction version accepted")
	}
	path := filepath.Join(t.TempDir(), "legacy-ledger.json")
	data, _ := json.Marshal(diskLedger{Version: 5, Config: f.cfg})
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, f.cfg); err == nil {
		t.Fatal("legacy ledger snapshot silently migrated")
	}
}

func TestScalarTotalsTrackValidatedBlocks(t *testing.T) {
	f := newFixture(t)
	if got := f.ledger.Totals(); got != (Totals{Tip: GenesisID(f.cfg)}) {
		t.Fatalf("unexpected genesis totals: %+v", got)
	}
	f.fund(t)
	s := f.ledger.Snapshot()
	got := f.ledger.Totals()
	if got != (Totals{Height: s.Height, Tip: s.Tip, Minted: s.Minted, Burned: s.Burned, Circulating: s.Circulating, WelcomeIssued: s.WelcomeIssued}) || got.Minted == 0 {
		t.Fatalf("totals do not match validated history: %+v", got)
	}
}
