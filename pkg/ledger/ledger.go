// Package ledger implements deterministic account transactions and a deliberately
// authority-signed development chain. A storage proof is not, by itself, a
// Sybil-resistant ordering/finality protocol. Do not expose this devnet as a
// permissionless currency: configured validators attest to proof verification.
package ledger

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"brivacoin.local/ibr/pkg/launchproof"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

const (
	MaxBlockBytes      = 2 * 1024 * 1024
	MaxBlockJSONBytes  = 4 * 1024 * 1024
	maxLedgerFileBytes = 256 * 1024 * 1024
)

// Config is a genesis commitment, shared verbatim by every node in one devnet.
// Changing any field produces a different genesis hash and network history.
type Config struct {
	// Config() snapshots carry this tip-specific view. It is never read
	// from JSON, persisted in genesis, or trusted when opening another ledger.
	active             []string
	bannedSeats        disabledSeats
	TestStarter        string   `json:"test_starter,omitempty"`
	EconomyVersion     uint8    `json:"economy_version,omitempty"`
	ChainID            string   `json:"chain_id"`
	GenesisTime        int64    `json:"genesis_time"`
	ValidatorPublicKey []byte   `json:"validator_public_key,omitempty"`
	Committee          [][]byte `json:"committee,omitempty"`
	CommitteeAddresses []string `json:"committee_addresses,omitempty"`
}

// SlotSeconds is the genesis-scoped settlement interval. The upfront economy
// keeps quick confirmations independent of its hour-long reward interval.
func (c Config) SlotSeconds() int64 {
	if c.OneTimeStorage() || policy.IsLab(c.ChainID) {
		return policy.LabSecondsPerSlot
	}
	return SecondsPerSlot
}

// An explicitly provisioned new genesis can select hourly issuance and upfront
// storage. Zero preserves the exact historical genesis and replay rules.
const UpfrontEconomyVersion = policy.UpfrontEconomyVersion

func (c Config) OneTimeStorage() bool { return c.EconomyVersion == UpfrontEconomyVersion }

func (c Config) LeaseEndSlot(start uint64) uint64 {
	if c.OneTimeStorage() {
		return math.MaxUint64
	}
	return start + policy.MonthlyLeaseSlots(c.ChainID)
}

func (c Config) AutomaticWelcome() bool {
	return c.OneTimeStorage() || policy.HasActivationBonus(c.ChainID)
}

func (c Config) IsLab() bool { return policy.IsLab(c.ChainID) }
func (c Config) TerminalSlots() uint64 {
	if c.OneTimeStorage() || policy.IsPublicBeta(c.ChainID) {
		return TerminalRewardSlots * policy.PublicBetaSlotsPerHour
	}
	if policy.IsCycleLab(c.ChainID) {
		return policy.LabSlotsPerEpoch * policy.Epochs
	}
	return TerminalRewardSlots
}

// HourlyEmission is the maximum proof reward available at this settlement slot.
// For upfront profiles transition also prevents repeated issuance for the same hour.
func (c Config) HourlyEmission(slot uint64) Amount {
	if c.OneTimeStorage() {
		hour := (slot + 1) / policy.PublicBetaSlotsPerHour
		if hour == 0 {
			return 0
		}
		return HourlyEmission(hour - 1)
	}
	if policy.IsPublicBeta(c.ChainID) {
		// Each group of short confirmation slots shares one real hour's budget.
		// Cumulative integer floors include every atom of the ordinary schedule.
		const perHour = policy.PublicBetaSlotsPerHour
		budget := uint64(HourlyEmission(slot / perHour))
		position := slot % perHour
		remainder := budget % perHour
		return Amount(budget/perHour + (position+1)*remainder/perHour - position*remainder/perHour)
	}
	if policy.IsCycleLab(c.ChainID) {
		return Amount(policy.LabHourly(slot))
	}
	return HourlyEmission(slot)
}

func (c Config) WelcomeLimit() Amount {
	if c.IsLab() {
		return Amount(policy.LabBudget)
	}
	return WelcomeBudget
}

// WelcomeGrant is the fixed credit for one distinct wallet on this genesis.
func (c Config) WelcomeGrant() Amount {
	if c.IsLab() && !c.AutomaticWelcome() {
		return Amount(policy.LabGrant)
	}
	return WelcomeAmount
}

// WelcomeRemaining returns unissued bonus atoms, independent of proof rewards,
// burned fees, and whether previously awarded balances have been spent.
func (c Config) WelcomeRemaining(issued Amount) Amount {
	limit := c.WelcomeLimit()
	if issued >= limit {
		return 0
	}
	return limit - issued
}

type Account struct {
	Banned                        bool `json:"banned,omitempty"`
	rounds, firstProof, lastProof uint64
	Accrued                       Amount `json:"accrued,omitempty"`
	Balance                       Amount `json:"balance"`
	Nonce                         uint64 `json:"nonce"`
	Welcomed                      bool   `json:"welcomed,omitempty"`
	// Contributed is reconstructed from earlier signed proof rounds, not from wallet balance.
	Contributed bool `json:"contributed,omitempty"`
}

type State struct {
	recoveryTime int64  // maximum signed recovery time reconstructed from verified blocks
	GapNext      uint64 `json:"gap_next,omitempty"`
	LaunchHours  uint64 `json:"launch_hours,omitempty"` // exclusive historical UTC hour boundary
	LaunchNext   uint64 `json:"launch_next,omitempty"`  // monotonic receipt cursor
	// Filled only by replaying blocks certified by the previous committee.
	active           []string
	rotationHeight   uint64
	rotationSlot     uint64
	governance       priceState
	Accounts         map[string]Account `json:"accounts"`
	WelcomeIssued    Amount             `json:"welcome_issued"`
	Minted           Amount             `json:"minted"`
	Burned           Amount             `json:"burned"`
	Circulating      Amount             `json:"circulating"`
	Height           uint64             `json:"height"`
	LastSlot         uint64             `json:"last_slot"`
	HasBlocks        bool               `json:"has_blocks"`
	Tip              string             `json:"tip"`
	ProofSlotSettled bool               `json:"proof_slot_settled,omitempty"`
	LastPaidHour     uint64             `json:"last_paid_hour,omitempty"`
	RewardedSlots    uint64             `json:"rewarded_slots"`
	FeeBurnCarry     uint8              `json:"fee_burn_carry"`
}

// Welcome-only blocks carry no transactions or host weights and do not settle
// an hourly proof slot. VerifiedHosts is an authority attestation covering successful, timely storage
// challenges for exactly Slot. The ledger verifies its authorized signature;
// the proof scheduler is responsible for challenge/lease verification first.
type Block struct {
	Recovery       *Recovery         `json:"recovery,omitempty"`
	Launch         *launchproof.Page `json:"launch,omitempty"`
	Penalty        *Penalty          `json:"penalty,omitempty"`
	Rotation       *Rotation         `json:"rotation,omitempty"`
	Approvals      []Attestation     `json:"approvals,omitempty"`
	Version        uint8             `json:"version"`
	ChainID        string            `json:"chain_id"`
	Height         uint64            `json:"height"`
	PreviousHash   string            `json:"previous_hash"`
	Slot           uint64            `json:"slot"`
	RewardIndex    uint64            `json:"reward_index"`
	Transactions   []Transaction     `json:"transactions"`
	VerifiedHosts  []HostWeight      `json:"verified_hosts"`
	OccupiedHosts  []HostWeight      `json:"occupied_hosts,omitempty"`
	WelcomeAddress string            `json:"welcome_address,omitempty"`
	Signature      []byte            `json:"signature"`
	Certificate    []Attestation     `json:"certificate,omitempty"`
}

func (b *Block) Sign(validator *wallet.Wallet) error {
	if validator == nil {
		return errors.New("nil block signer")
	}
	if err := b.validateShape(); err != nil {
		return err
	}
	b.Signature = validator.Sign(b.signingBytes())
	return nil
}

func (b Block) Hash() string {
	h := sha256.New()
	h.Write(b.signingBytes())
	h.Write(b.Signature)
	return hex.EncodeToString(h.Sum(nil))
}

func (b Block) signingBytes() []byte {
	w := newCanonical("IBR/v6/block/devnet")
	w.u8(b.Version)
	w.str(b.ChainID)
	w.u64(b.Height)
	w.str(b.PreviousHash)
	w.u64(b.Slot)
	w.u64(b.RewardIndex)
	w.u64(uint64(len(b.Transactions)))
	for _, tx := range b.Transactions {
		w.blob(tx.signingBytes())
		w.blob(tx.Signature)
	}
	w.weights(b.VerifiedHosts)
	if (Config{ChainID: b.ChainID}).PairNetwork() {
		w.str("IBR/pair/v1/verified-occupancy")
		w.weights(b.OccupiedHosts)
	}
	w.str(b.WelcomeAddress)
	if b.Launch != nil {
		w.str("launch/v1")
		digest := b.Launch.Digest()
		w.blob(digest[:])
	}
	if b.Recovery != nil {
		b.Recovery.write(w)
	}
	if b.Rotation != nil {
		b.Rotation.write(w)
	}
	if b.Penalty != nil {
		w.str("penalty/v1")
		w.str(b.Penalty.digest())
	}
	return w.Bytes()
}

func (b Block) validateShape() error {
	if b.Recovery != nil && !b.recoveryOnly() {
		return errors.New("recovery certificate must change membership only")
	}
	// The signed block does not duplicate the genesis economy version. A cycle
	// rehearsal may cap its reward count below the normal hourly schedule.
	// transition separately checks the exact index against pinned genesis state.
	maxRewardIndex := max((Config{ChainID: b.ChainID}).TerminalSlots(), TerminalRewardSlots)
	if b.Version != ProtocolVersion || !validChainID(b.ChainID) || b.Height == 0 || !validHash(b.PreviousHash) || len(b.Transactions) > MaxTransactionsPerBlock || b.RewardIndex > maxRewardIndex {
		return errors.New("invalid block header or transaction count")
	}
	if b.Launch != nil && (!strings.HasPrefix(b.ChainID, launchPrefix) && !pairLaunchName(b.ChainID) || b.Penalty != nil || b.Rotation != nil || b.WelcomeAddress != "" || len(b.Transactions) != 0 || len(b.VerifiedHosts) != 0 || !b.Launch.ShapeOK()) {
		return errors.New("invalid launch block")
	}
	if b.Penalty != nil && (!(Config{ChainID: b.ChainID}).Rotating() || b.Rotation != nil || b.WelcomeAddress != "" || len(b.Transactions) != 0 || len(b.VerifiedHosts) != 0) {
		return errors.New("invalid penalty block")
	}
	if b.Rotation != nil {
		if !(Config{ChainID: b.ChainID}).Rotating() || b.WelcomeAddress != "" || len(b.Transactions) != 0 || len(b.VerifiedHosts) != 0 || !b.Rotation.validShape(Config{ChainID: b.ChainID}) {
			return errors.New("invalid rotation block")
		}
	}
	if len(b.Approvals) > maxCommitteeMembers || len(b.Approvals) > 0 && !(Config{ChainID: b.ChainID}).Rotating() {
		return errors.New("invalid approval count")
	}
	for _, a := range b.Approvals {
		if len(a.PublicKey) != ed25519.PublicKeySize || len(a.Signature) != ed25519.SignatureSize {
			return errors.New("invalid approval shape")
		}
	}
	if len(b.Certificate) > maxCommitteeMembers {
		return errors.New("too many committee signatures")
	}
	for _, v := range b.Certificate {
		if len(v.PublicKey) > ed25519.PublicKeySize || len(v.Signature) != ed25519.SignatureSize {
			return errors.New("invalid committee signature length")
		}
	}
	if len(b.Signature) != 0 && len(b.Signature) != ed25519.SignatureSize {
		return errors.New("invalid block signature length")
	}
	if b.WelcomeAddress != "" {
		if !wallet.ValidateAddress(b.WelcomeAddress) || len(b.Transactions) != 0 || len(b.VerifiedHosts) != 0 {
			return errors.New("invalid welcome block")
		}
	}
	if err := validateWeights(b.VerifiedHosts, true); err != nil {
		return err
	}
	if err := b.checkCapacityWeights(); err != nil {
		return err
	}
	// Bound the size before allocating the complete signing buffer.
	estimated := 256 + (len(b.VerifiedHosts)+len(b.OccupiedHosts))*60
	for i, tx := range b.Transactions {
		if err := tx.validateShape(b.ChainID); err != nil {
			return transactionError(i, err)
		}
		if len(tx.Signature) != ed25519.SignatureSize {
			return errors.New("invalid transaction signature length")
		}
		estimated += 512 + len(tx.Hosts)*60
		if estimated > MaxBlockBytes {
			return errors.New("block exceeds byte limit")
		}
	}
	encoded, err := json.Marshal(b)
	if err != nil || len(encoded) > MaxBlockJSONBytes {
		return errors.New("block exceeds JSON transport limit")
	}
	return nil
}

type Ledger struct {
	launchCheck launchCheck
	membership  []membership
	mu          sync.RWMutex
	cfg         Config
	state       State
	blocks      []Block
	payouts     []map[string]Amount
	index       confirmationIndex
	archive     archiveCursor
}

func New(cfg Config) (*Ledger, error) {
	cfg.bannedSeats = disabledSeats{}
	cfg.active = nil // A new ledger always starts at the pinned genesis roster.
	if err := validateConfig(cfg); err != nil {
		return nil, err
	}
	cfg = cloneConfig(cfg)
	state := State{Accounts: map[string]Account{}, Tip: genesisHash(cfg)}
	if cfg.OneTimeStorage() {
		state.governance.Rate = upfrontStorageRate
	}
	return &Ledger{cfg: cfg, state: state}, nil
}

func validateConfig(cfg Config) error {
	if strings.HasPrefix(cfg.ChainID, launchPrefix) && cfg.LaunchOperator() == "" {
		return errors.New("invalid one-time launch operator")
	}
	if cfg.Rotating() && (!cfg.HourlyPayouts() || len(cfg.CommitteeAddresses) != cfg.foundingSeats()) {
		return errors.New("invalid rotating committee genesis")
	}
	if cfg.EconomyVersion > policy.HourlyDualVersion || (cfg.HourlyPayouts() && (!policy.HasActivationBonus(cfg.ChainID) || cfg.GenesisTime%3600 != 0 || cfg.TestStarter != "")) || !validChainID(cfg.ChainID) || cfg.GenesisTime < 0 || cfg.GenesisTime > math.MaxInt64-int64(TerminalRewardSlots)*SecondsPerSlot || cfg.GenesisTime%cfg.SlotSeconds() != 0 || !cfg.validValidators() {
		return errors.New("invalid devnet genesis configuration")
	}
	return nil
}

// GenesisID commits to this protocol version, monetary rules and configured public roles.
func GenesisID(cfg Config) string { return genesisHash(cfg) }

func genesisHash(cfg Config) string {
	w := newCanonical("IBR/v6/genesis/devnet")
	w.str(cfg.ChainID)
	w.u64(uint64(cfg.GenesisTime))
	w.blob(cfg.ValidatorPublicKey)
	if cfg.TestStarter != "" {
		w.str("public-test/one-host-until-second-grant/v1")
		w.str(cfg.TestStarter)
	}
	if len(cfg.CommitteeAddresses) != 0 {
		if cfg.Rotating() {
			cfg.writeRotationRules(w)
			if operator := cfg.LaunchOperator(); operator != "" {
				if cfg.PairNetwork() {
					w.str("IBR/community-pair-v1/drand-disk-rfc3161/initial-and-quiet-hours/v1")
				} else {
					w.str("IBR/community-open/s1/drand-disk-rfc3161/closed-hours/v1")
				}
				w.str(operator)
			}
		} else {
			w.str("crash-committee-address-ballots/v2")
		}
		w.u64(uint64(len(cfg.CommitteeAddresses)))
		for _, address := range cfg.CommitteeAddresses {
			w.str(address)
		}
	}
	if len(cfg.Committee) != 0 {
		w.str("crash-committee-key-ballots/v2")
		w.u64(uint64(len(cfg.Committee)))
		for _, key := range cfg.Committee {
			w.blob(key)
		}
	}
	w.u64(uint64(MaxSupply))
	w.u64(uint64(Premine))
	w.u64(uint64(WelcomeBudget))
	w.u64(uint64(WelcomeAmount))
	w.u64(uint64(ProofBudget))
	w.str(Ticker)
	w.u64(ProtocolVersion)
	w.u64(SlotsPerEpoch)
	w.u64(TerminalRewardSlots)
	w.u64(HalvingDays)
	w.u64(BurnPercent)
	w.u64(uint64(AtomsPerIBR))
	if cfg.StorageChoice() {
		w.str("storage/30-days-or-until-deleted/v2")
		if cfg.HourlyPayouts() {
			w.str("rewards/confirmed-slot-shares/utc-hour-close/v1")
			w.u64(policy.PublicBetaSlotsPerHour)
		}
		w.u64(uint64(initialStorageRate))
		w.u64(uint64(permanentMultiplier))
	} else if cfg.OneTimeStorage() {
		w.str("storage-until-deleted/hourly-proof-issuance/v1")
		w.u64(uint64(upfrontStorageRate))
		w.u64(uint64(cfg.SlotSeconds()))
		w.u64(policy.PublicBetaSlotsPerHour)
	} else {
		w.str("storage-price/30-days;parcel-burn;host-weighted-governance/v1")
		w.u64(uint64(initialStorageRate))
	}
	w.u64(uint64(maxStorageRate))
	times := schedule(cfg)
	for _, parameter := range []uint64{times.first, times.period, times.duration, times.lookback, times.minimumRounds, 5000, uint64(times.minimumVoters), 25} {
		w.u64(parameter)
	}
	w.u64(policy.StorageBytesPerAtom)
	w.u64(policy.ParcelBaseAtoms)
	w.u64(policy.ParcelBytesPerAtom)
	w.u64(policy.MaxParcelWire)
	w.u64(policy.MaxUploadBytes)
	w.u64(policy.MaxUploadHosts)
	w.u64(policy.MaxShardCopies)
	w.u64(policy.MaxAttachmentBytes)
	w.str("funded-lease-admission/v1")
	w.u64(cfg.LeaseEndSlot(0))
	if cfg.IsLab() {
		if cfg.AutomaticWelcome() {
			w.str("public-test/wallet-activation/v1")
		} else {
			w.str("isolated-fast-lab/faucet/v2")
		}
		w.u64(cfg.TerminalSlots())
		w.u64(uint64(cfg.SlotSeconds()))
		w.u64(uint64(cfg.WelcomeGrant()))
		w.u64(uint64(cfg.WelcomeLimit()))
	}
	h := sha256.Sum256(w.Bytes())
	return hex.EncodeToString(h[:])
}

// WelcomeClaimed is independent of balance/nonce, and survives spending/reinstall.
func (l *Ledger) WelcomeClaimed(address string) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.state.Accounts[address].Welcomed
}

// HasVerifiedContribution is a development-ledger attestation, not independently
// verifiable physical storage. Receiving transfers or fees alone does not qualify.
func (l *Ledger) HasVerifiedContribution(address string) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.state.Accounts[address].Contributed
}

// NextWelcomeSlot anchors a claim to the settled chain, independent of local time.
func (l *Ledger) NextWelcomeSlot() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.state.nextWelcomeSlot()
}

func (s *State) nextWelcomeSlot() uint64 {
	if s.HasBlocks {
		return s.LastSlot + 1
	}
	return 0
}

// MakeWelcomeBlock makes a candidate grant without consuming the next proof slot.
func (l *Ledger) MakeWelcomeBlock(slot uint64, address string) (Block, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	b := Block{Version: ProtocolVersion, ChainID: l.cfg.ChainID, Height: l.state.Height + 1, PreviousHash: l.state.Tip, Slot: slot, RewardIndex: l.state.RewardedSlots, WelcomeAddress: address}
	return b, b.validateShape()
}

func (l *Ledger) Config() Config {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return cloneConfig(l.activeConfigLocked())
}
func (l *Ledger) Balance(address string) Amount {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.state.Accounts[address].Balance
}
func (l *Ledger) Nonce(address string) uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.state.Accounts[address].Nonce
}

// ConfirmedTransaction returns a detached copy of a transaction from locally
// validated blocks. Never treat a mempool acknowledgement as payment.
func (l *Ledger) ConfirmedTransaction(id string) (Transaction, bool) {
	if !validHash(id) {
		return Transaction{}, false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	if tx := l.index.transactions[id]; tx != nil {
		return cloneTransaction(*tx), true
	}
	return Transaction{}, false
}

func (l *Ledger) Height() uint64  { l.mu.RLock(); defer l.mu.RUnlock(); return l.state.Height }
func (l *Ledger) Tip() string     { l.mu.RLock(); defer l.mu.RUnlock(); return l.state.Tip }
func (l *Ledger) Snapshot() State { l.mu.RLock(); defer l.mu.RUnlock(); return cloneState(l.state) }

// Totals is a consistent scalar-only view of the locally validated ledger.
// WelcomeIssued measures cumulative activation and faucet credits, separately from proof issuance.
type Totals struct {
	Tip           string
	Height        uint64
	Minted        Amount
	Burned        Amount
	Circulating   Amount
	WelcomeIssued Amount
}

func (l *Ledger) Totals() Totals {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.state.totals()
}

// WalletTotals reads one wallet and global monetary counters at the same tip.
func (l *Ledger) WalletTotals(address string) (Account, Totals) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.state.Accounts[address], l.state.totals()
}

func (s *State) totals() Totals {
	return Totals{Height: s.Height, Tip: s.Tip, Minted: s.Minted, Burned: s.Burned,
		Circulating: s.Circulating, WelcomeIssued: s.WelcomeIssued}
}

// BlocksSince returns blocks after the supplied applied height, as independent
// copies. Height 0 requests the complete chain (genesis is not a minted block).
func (l *Ledger) BlocksSince(height uint64) []Block {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if height >= uint64(len(l.blocks)) {
		return nil
	}
	result := make([]Block, len(l.blocks)-int(height))
	for i := range result {
		result[i] = cloneBlock(l.blocks[int(height)+i])
	}
	return result
}

// BlockAt returns one independent block copy using its 1-based applied height.
// RPC callers should use this bounded operation instead of cloning all history.
func (l *Ledger) BlockAt(height uint64) (Block, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if height == 0 || height > uint64(len(l.blocks)) {
		return Block{}, false
	}
	return cloneBlock(l.blocks[height-1]), true
}

// PayoutsAt returns exact credited host earnings for one accepted
// block, excluding ordinary transfers. It includes persisted rounding carries
// by construction: this history is regenerated during verified block replay.
func (l *Ledger) PayoutsAt(height uint64) (map[string]Amount, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if height == 0 || height > uint64(len(l.payouts)) {
		return nil, false
	}
	result := make(map[string]Amount, len(l.payouts[height-1]))
	for address, amount := range l.payouts[height-1] {
		result[address] = amount
	}
	return result, true
}

// MakeBlock prepares the next candidate; this does not sign, validate or apply
// it. A stale candidate fails against a changed tip instead of double-paying.
func (l *Ledger) MakeBlock(slot uint64, txs []Transaction, verified []HostWeight) (Block, error) {
	return l.MakeCapacityBlock(slot, txs, verified, nil)
}

// MakeCapacityBlock binds the complete reserved and paid weight lists to a
// single tip and slot. Legacy networks have no separate occupied weights.
func (l *Ledger) MakeCapacityBlock(slot uint64, txs []Transaction, verified, occupied []HostWeight) (Block, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	b := Block{Version: ProtocolVersion, ChainID: l.cfg.ChainID, Height: l.state.Height + 1, PreviousHash: l.state.Tip, Slot: slot, RewardIndex: l.state.RewardedSlots}
	b.Transactions = make([]Transaction, len(txs))
	for i := range txs {
		b.Transactions[i] = cloneTransaction(txs[i])
	}
	b.OccupiedHosts = append([]HostWeight(nil), occupied...)
	sort.Slice(b.OccupiedHosts, func(i, j int) bool { return b.OccupiedHosts[i].Address < b.OccupiedHosts[j].Address })
	b.VerifiedHosts = append([]HostWeight(nil), verified...)
	sort.Slice(b.VerifiedHosts, func(i, j int) bool { return b.VerifiedHosts[i].Address < b.VerifiedHosts[j].Address })
	if err := b.validateShape(); err != nil {
		return Block{}, err
	}
	return b, nil
}

// ApplyBlock validates against a private snapshot and commits only after every
// check succeeds. now is injectable for deterministic tests. Production callers
// must pass their actual clock and separately define a network clock policy.
func (l *Ledger) ApplyBlock(block Block, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	block = cloneBlock(block)
	next, payouts, err := l.validateAndApply(block, now)
	if err != nil {
		return err
	}
	l.blocks = append(l.blocks, block)
	l.index.add(block.Transactions)
	l.state = next
	if block.Recovery != nil || block.Rotation != nil || block.Penalty != nil {
		l.indexMembershipLocked()
	}
	l.payouts = append(l.payouts, payouts)
	return nil
}

// ApplyBlockAndSave is the restart-safe settlement entry point. A rejected
// write changes neither the in-memory tip nor balances. Once the atomic rename
// succeeds, the complete accepted block is present for replay after a crash.
func (l *Ledger) ApplyBlockAndSave(block Block, now time.Time, path string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	block = cloneBlock(block)
	next, payouts, err := l.validateAndApply(block, now)
	if err != nil {
		return err
	}
	blocks := append(l.blocks, block)
	if err := l.persist(path, blocks, true); err != nil {
		return err
	}
	l.blocks = blocks
	l.index.add(block.Transactions)
	l.state = next
	if block.Recovery != nil || block.Rotation != nil || block.Penalty != nil {
		l.indexMembershipLocked()
	}
	l.payouts = append(l.payouts, payouts)
	return nil
}

func (l *Ledger) validateAndApply(b Block, now time.Time) (State, map[string]Amount, error) {
	if err := b.validateShape(); err != nil {
		return State{}, nil, err
	}
	if err := l.verifyBlockSignature(b); err != nil {
		return State{}, nil, err
	}
	return l.transition(b, now)
}

func (l *Ledger) transition(b Block, now time.Time) (State, map[string]Amount, error) {
	if l.cfg.FounderOnly() {
		return State{}, nil, errors.New("private founding profile only records provisional evidence")
	}
	if b.ChainID != l.cfg.ChainID || b.Height != l.state.Height+1 || b.PreviousHash != l.state.Tip {
		return State{}, nil, errors.New("block does not extend this chain")
	}
	if l.starterOpen() && b.WelcomeAddress == "" && !l.starterBlock(b) {
		return State{}, nil, errors.New("only initial capacity or a second wallet activation is available during startup")
	}
	if b.RewardIndex != l.state.RewardedSlots {
		return State{}, nil, errors.New("incorrect verified reward index")
	}
	if b.Launch != nil {
		return l.applyLaunch(b, now)
	}
	if l.state.Height == 0 && l.cfg.LaunchOperator() != "" {
		return State{}, nil, errors.New("a certified launch boundary is required first")
	}
	if b.Recovery != nil {
		return l.applyRecovery(b, now)
	}
	if b.Penalty != nil {
		return l.applyPenalty(b, now)
	}
	if l.cfg.Rotating() {
		if err := l.checkSanctions(b); err != nil {
			return State{}, nil, err
		}
	}
	if b.Rotation != nil {
		return l.applyRotation(b, now)
	}
	if b.WelcomeAddress != "" {
		if l.cfg.HourlyPayouts() && now.Unix() < l.cfg.GenesisTime {
			return State{}, nil, errors.New("activation before network start")
		}
		return l.applyWelcome(b)
	}
	if l.state.HasBlocks {
		if b.Slot < l.state.LastSlot {
			return State{}, nil, errors.New("stale hourly slot")
		}
		if b.Slot == l.state.LastSlot {
			// Payment throughput is independent of the proof reward interval.
			// Only a committee genesis admits multiple blocks in one slot.
			txOnly := len(b.Transactions) > 0 && len(b.VerifiedHosts) == 0
			firstProof := len(b.VerifiedHosts) > 0 && !l.state.ProofSlotSettled
			if !l.cfg.IsCommittee() || (!txOnly && !firstProof) {
				return State{}, nil, errors.New("hourly slot already settled")
			}
		}
	}
	if b.Slot >= uint64((math.MaxInt64-l.cfg.GenesisTime)/l.cfg.SlotSeconds()) {
		return State{}, nil, errors.New("slot timestamp overflow")
	}
	end := l.cfg.GenesisTime + int64(b.Slot+1)*l.cfg.SlotSeconds()
	if now.Unix() < end {
		return State{}, nil, errors.New("cannot settle an unfinished hourly slot")
	}
	next := cloneState(l.state)
	next.governance.advance(schedule(l.cfg), b.Slot, l.blocks)
	payouts := map[string]Amount{}
	// Apply transactions before this hour's emission; unconfirmed rewards cannot
	// finance a fee. Ordinary transfers do not alter the storage burn carry.
	for i, tx := range b.Transactions {
		if err := tx.Verify(l.cfg); err != nil {
			return State{}, nil, transactionError(i, err)
		}
		if err := tx.checkStorageRate(next.governance.rate()); err != nil {
			return State{}, nil, transactionError(i, err)
		}
		if err := applyTransaction(&next, tx, payouts); err != nil {
			return State{}, nil, transactionError(i, err)
		}
	}
	// A missing last round must not lose already certified work. Settle it
	// before adding any shares belonging to the following hour.
	if l.cfg.HourlyPayouts() && b.Slot/policy.PublicBetaSlotsPerHour > next.LastPaidHour {
		if err := next.closeHour(b.Slot/policy.PublicBetaSlotsPerHour, payouts); err != nil {
			return State{}, nil, err
		}
	}
	if len(b.VerifiedHosts) > 0 {
		emission := l.cfg.HourlyEmission(b.Slot)
		if l.cfg.OneTimeStorage() {
			hour := (b.Slot + 1) / policy.PublicBetaSlotsPerHour
			if hour <= next.LastPaidHour {
				emission = 0
			} else if emission > 0 {
				next.LastPaidHour = hour
			}
		}
		if next.Minted > MaxSupply || emission > MaxSupply-next.Minted {
			return State{}, nil, errors.New("lifetime mint cap exceeded")
		}
		shares, err := b.proofShares(emission)
		if err != nil {
			return State{}, nil, err
		}
		for address, amount := range shares {
			if l.cfg.HourlyPayouts() {
				a := next.Accounts[address]
				a.Accrued, err = addAmount(a.Accrued, amount)
				if err != nil {
					return State{}, nil, err
				}
				next.Accounts[address] = a
			} else if err := creditPayout(&next, address, amount, payouts); err != nil {
				return State{}, nil, err
			}
		}
		if b.Slot < l.cfg.TerminalSlots() {
			for _, host := range b.VerifiedHosts {
				a := next.Accounts[host.Address]
				a.Contributed = true
				if l.cfg.Rotating() && host.Bytes >= minimumValidatorBytes {
					if a.rounds == 0 {
						a.firstProof = b.Slot
					}
					a.rounds++
					a.lastProof = b.Slot
				}
				next.Accounts[host.Address] = a
			}
		}
		if l.cfg.HourlyPayouts() {
			if (b.Slot+1)%policy.PublicBetaSlotsPerHour == 0 {
				if err := next.closeHour((b.Slot+1)/policy.PublicBetaSlotsPerHour, payouts); err != nil {
					return State{}, nil, err
				}
			}
		} else {
			next.Minted += emission
		}
		// Count verified hours for reporting; issuance is based on calendar slot.
		if next.RewardedSlots < l.cfg.TerminalSlots() && (!l.cfg.OneTimeStorage() || emission > 0) {
			next.RewardedSlots++
		}
	}
	if next.Minted > MaxSupply || next.Burned > next.Minted {
		return State{}, nil, errors.New("supply invariant failed")
	}
	next.Circulating = next.Minted - next.Burned
	var sum Amount
	for _, account := range next.Accounts {
		var err error
		sum, err = addAmount(sum, account.Balance)
		if err != nil {
			return State{}, nil, err
		}
	}
	if sum != next.Circulating {
		return State{}, nil, errors.New("ledger conservation invariant failed")
	}
	next.Height = b.Height
	if l.cfg.IsCommittee() {
		next.ProofSlotSettled = len(b.VerifiedHosts) > 0 || (l.state.HasBlocks && l.state.LastSlot == b.Slot && l.state.ProofSlotSettled)
	}
	next.LastSlot = b.Slot
	next.HasBlocks = true
	next.Tip = b.Hash()
	return next, payouts, nil
}

// Grants and their budgets are replayed under the same ledger lock as regular blocks.
func (l *Ledger) applyWelcome(b Block) (State, map[string]Amount, error) {
	if b.Slot != l.state.nextWelcomeSlot() {
		return State{}, nil, errors.New("welcome claim does not reference the next chain slot")
	}
	if l.state.Accounts[b.WelcomeAddress].Welcomed {
		return State{}, nil, errors.New("wallet already received welcome IBR")
	}
	grant := l.cfg.WelcomeGrant()
	if !policy.CanIssueGrant(uint64(l.state.WelcomeIssued), uint64(l.state.Minted), uint64(l.cfg.WelcomeLimit()), uint64(grant)) {
		return State{}, nil, errors.New("welcome allocation exhausted")
	}
	next := cloneState(l.state)
	if err := credit(&next, b.WelcomeAddress, grant); err != nil {
		return State{}, nil, err
	}
	a := next.Accounts[b.WelcomeAddress]
	a.Welcomed = true
	next.Accounts[b.WelcomeAddress] = a
	next.WelcomeIssued += grant
	next.Minted += grant
	next.Circulating = next.Minted - next.Burned
	next.Height = b.Height
	next.Tip = b.Hash()
	return next, map[string]Amount{}, nil
}

func applyTransaction(state *State, tx Transaction, payouts map[string]Amount) error {
	sender := tx.Sender()
	account := state.Accounts[sender]
	if account.Nonce == math.MaxUint64 || tx.Nonce != account.Nonce+1 {
		return errors.New("invalid or replayed account nonce")
	}
	if tx.Kind == PriceVote {
		if err := state.governance.checkVote(tx); err != nil {
			return err
		}
		state.governance.Votes[sender] = tx.VotePrice
		account.Nonce = tx.Nonce
		state.Accounts[sender] = account
		return nil
	}
	if account.Balance < tx.Amount {
		return errors.New("insufficient IBR balance")
	}
	account.Balance -= tx.Amount
	account.Nonce = tx.Nonce
	state.Accounts[sender] = account
	if tx.Kind == Transfer {
		return credit(state, tx.To, tx.Amount)
	}
	if tx.Kind == PrivateDelivery {
		fee, e := policy.ParcelFee(tx.DeliveryBytes)
		if e != nil || tx.Amount < Amount(fee) {
			return errors.New("invalid delivery fee")
		}
		state.Burned, e = addAmount(state.Burned, Amount(fee))
		if e != nil {
			return e
		}
		return credit(state, tx.To, tx.Amount-Amount(fee))
	}
	split, err := SplitStorageFee(tx.Amount, state.FeeBurnCarry)
	if err != nil {
		return err
	}
	shares, err := distribute(split.Hosts, tx.Hosts)
	if err != nil {
		return err
	}
	for address, amount := range shares {
		if err := creditPayout(state, address, amount, payouts); err != nil {
			return err
		}
	}
	state.Burned, err = addAmount(state.Burned, split.Burn)
	if err != nil {
		return err
	}
	state.FeeBurnCarry = split.BurnCarry
	return nil
}

func creditPayout(state *State, address string, amount Amount, payouts map[string]Amount) error {
	if amount == 0 {
		return nil
	}
	if err := credit(state, address, amount); err != nil {
		return err
	}
	if payouts != nil {
		previous := payouts[address]
		if uint64(amount) > math.MaxUint64-uint64(previous) {
			return errors.New("payout reporting overflow")
		}
		payouts[address] = previous + amount
	}
	return nil
}

func credit(state *State, address string, amount Amount) error {
	account := state.Accounts[address]
	balance, err := addAmount(account.Balance, amount)
	if err != nil {
		return err
	}
	account.Balance = balance
	state.Accounts[address] = account
	return nil
}

func cloneState(s State) State {
	s.active = append([]string(nil), s.active...)
	s.governance = s.governance.clone()
	s.Accounts = func() map[string]Account {
		m := make(map[string]Account, len(s.Accounts))
		for k, v := range s.Accounts {
			m[k] = v
		}
		return m
	}()
	return s
}
func cloneBlock(b Block) Block {
	if b.Recovery != nil {
		b.Recovery = b.Recovery.clone()
	}
	if b.Launch != nil {
		page := b.Launch.Clone()
		b.Launch = &page
	}
	if b.Penalty != nil {
		p := *b.Penalty
		b.Penalty = &p
	}
	if b.Rotation != nil {
		b.Rotation = b.Rotation.clone()
	}
	b.Approvals = append([]Attestation(nil), b.Approvals...)
	for i := range b.Approvals {
		b.Approvals[i].PublicKey = append([]byte(nil), b.Approvals[i].PublicKey...)
		b.Approvals[i].Signature = append([]byte(nil), b.Approvals[i].Signature...)
	}
	txs := make([]Transaction, len(b.Transactions))
	for i := range txs {
		txs[i] = cloneTransaction(b.Transactions[i])
	}
	b.Transactions = txs
	b.VerifiedHosts = append([]HostWeight(nil), b.VerifiedHosts...)
	b.OccupiedHosts = append([]HostWeight(nil), b.OccupiedHosts...)
	b.Signature = append([]byte(nil), b.Signature...)
	b.Certificate = append([]Attestation(nil), b.Certificate...)
	for i := range b.Certificate {
		b.Certificate[i].PublicKey = append([]byte(nil), b.Certificate[i].PublicKey...)
		b.Certificate[i].Signature = append([]byte(nil), b.Certificate[i].Signature...)
	}
	return b
}

type diskLedger struct {
	Archive *archiveHeader `json:"archive,omitempty"`
	Version int            `json:"version"`
	Config  Config         `json:"config"`
	Blocks  []Block        `json:"blocks"`
}

// Save atomically publishes a replayable snapshot. Keep the adjacent
// .segments directory with hourly snapshots when making a backup. Callers must
// serialize Save with their higher-level settlement commit if crash-safe reward
// receipts and manifests must commit together. State itself is never trusted
// from disk; Load reconstructs it by validating every block.
func (l *Ledger) Save(path string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.persist(path, l.blocks, false)
}

func writeSnapshot(path string, disk diskLedger) error {
	data, err := json.Marshal(disk)
	if err != nil {
		return err
	}
	if len(data) > maxLedgerFileBytes {
		return errors.New("development ledger snapshot exceeds 256 MiB; migrate persistence")
	}
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return errors.New("ledger destination is not a regular file")
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".ledger-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(name, path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// Load requires the expected genesis config, preventing a file from silently
// changing the accepted validator or network identity. Future-dated blocks
// are rejected using the real local clock during replay.
func Load(path string, cfg Config) (*Ledger, error) { return LoadAt(path, cfg, time.Now()) }

func LoadAt(path string, cfg Config, now time.Time) (*Ledger, error) {
	l, err := New(cfg)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxLedgerFileBytes {
		return nil, errors.New("invalid ledger snapshot")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("ledger changed while opening")
	}
	decoder := json.NewDecoder(io.LimitReader(f, maxLedgerFileBytes+1))
	decoder.DisallowUnknownFields()
	var disk diskLedger
	if err := decoder.Decode(&disk); err != nil {
		return nil, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("trailing ledger data")
	}
	if disk.Version != ProtocolVersion || disk.Config.EconomyVersion != cfg.EconomyVersion || genesisHash(disk.Config) != genesisHash(cfg) {
		return nil, errors.New("ledger genesis configuration mismatch")
	}
	if disk.Archive != nil {
		if err := l.replayArchived(path, disk, now); err != nil {
			return nil, err
		}
		return l, nil
	}
	for i, b := range disk.Blocks {
		if err := l.ApplyBlock(b, now); err != nil {
			return nil, fmt.Errorf("replay block %d: %w", i+1, err)
		}
	}
	return l, nil
}
