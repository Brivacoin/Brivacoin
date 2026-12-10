package rewards

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"slices"
	"sort"
	"sync"
	"time"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/wallet"
)

var ErrNoVerifiedStorage = errors.New("no independently verified storage for this slot")

const SamplesPerShard = 4
const ProofTimeout = 10 * time.Second

type Verifier interface {
	RequestProof(context.Context, string, string, uint32) (proof.Proof, error)
}

type Config struct {
	Ledger     *ledger.Ledger
	Signer     *wallet.Wallet
	Verifier   Verifier
	LedgerPath string
	StatePath  string
	Now        func() time.Time
}

type leaseEntry struct {
	SpreadSeats []spreadSeat       `json:"spread_seats,omitempty"`
	Reservation *UploadReservation `json:"upload_reservation,omitempty"`
	Original    *Lease             `json:"committee_initial_lease,omitempty"`

	Lease            Lease        `json:"lease"`
	Repaired         []Assignment `json:"repaired,omitempty"`
	RepairHistory    []Assignment `json:"repair_history,omitempty"`
	TrustedBootstrap bool         `json:"trusted_bootstrap,omitempty"`
}
type persisted struct {
	Retired map[string]retiredStorage `json:"retired_storage,omitempty"`
	Version int                       `json:"version"`
	Leases  []leaseEntry              `json:"leases"`
	Pending []ledger.Transaction      `json:"pending"`
}
type Engine struct {
	capacity    capacityChecks
	mu          sync.Mutex
	cfg         Config
	state       persisted
	fatal       error
	repairGrant *RepairWrite
	ticking     bool
}
type Result struct {
	Slot                 uint64 `json:"slot"`
	BlockHash            string `json:"block_hash"`
	VerifiedBytes        uint64 `json:"verified_bytes"`
	FailedAssignments    int    `json:"failed_assignments"`
	SettledTransactions  int    `json:"settled_transactions"`
	DeferredTransactions int    `json:"deferred_transactions"`
}

func New(cfg Config) (*Engine, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Ledger == nil || cfg.Signer == nil || cfg.Verifier == nil {
		return nil, errors.New("missing devnet coordinator dependency")
	}
	if _, member := cfg.Ledger.Config().CommitteeIndex(cfg.Signer.PublicKey()); !member && !cfg.Ledger.Config().Rotating() && !bytes.Equal(cfg.Signer.PublicKey(), cfg.Ledger.Config().ValidatorPublicKey) {
		return nil, errors.New("wallet is not the pinned devnet validator")
	}
	e := &Engine{cfg: cfg, state: persisted{Version: ledger.ProtocolVersion}}
	if cfg.StatePath != "" {
		data, err := localfs.Read(cfg.StatePath, 32<<20)
		if err == nil {
			seed := cfg.Signer.Seed()
			defer clear(seed)
			plain, err := localfs.Open(seed, data, "coordinator")
			if err != nil {
				return nil, err
			}
			defer clear(plain)
			if err = json.Unmarshal(plain, &e.state); err != nil {
				return nil, err
			}
			if e.state.Version != ledger.ProtocolVersion || len(e.state.Leases) > MaxLeases || len(e.state.Pending) > ledger.MaxTransactionsPerBlock {
				return nil, errors.New("invalid coordinator snapshot")
			}
			seenLeases := make(map[string]bool, len(e.state.Leases))
			for _, x := range e.state.Leases {
				if err = x.Lease.Verify(cfg.Ledger.Config()); err != nil {
					return nil, err
				}
				if x.Reservation != nil && (!x.Reservation.authentic(x.Lease) || x.TrustedBootstrap || x.Lease.Revision != 0 || !cfg.Ledger.Config().IsCommittee()) {
					return nil, errors.New("invalid saved upload reservation")
				}
				if len(x.Repaired) > 0 {
					if x.TrustedBootstrap || !x.Lease.AutoRepair || validateRepaired(x.Lease, x.Repaired) != nil {
						return nil, errors.New("invalid delegated repair placements")
					}
				}
				if !x.validSpreadSeats() {
					return nil, errors.New("invalid automatic custody in coordinator snapshot")
				}
				if seenLeases[x.Lease.ID] {
					return nil, errors.New("duplicate lease ID in coordinator snapshot")
				}
				seenLeases[x.Lease.ID] = true
			}
			seenSenders := make(map[string]bool, len(e.state.Pending))
			for _, tx := range e.state.Pending {
				if err = tx.Verify(cfg.Ledger.Config()); err != nil {
					return nil, err
				}
				if seenSenders[tx.Sender()] {
					return nil, errors.New("duplicate pending sender in coordinator snapshot")
				}
				seenSenders[tx.Sender()] = true
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	e.pruneSettled()
	return e, nil
}

func (e *Engine) save() error {
	if e.cfg.StatePath == "" {
		return nil
	}
	plain, err := json.Marshal(e.state)
	if err != nil {
		return err
	}
	defer clear(plain)
	seed := e.cfg.Signer.Seed()
	defer clear(seed)
	data, err := localfs.Seal(seed, plain, "coordinator")
	if err != nil {
		return err
	}
	if len(data) > 32<<20 {
		return errors.New("coordinator snapshot exceeds its readable size limit")
	}
	return localfs.AtomicWrite(e.cfg.StatePath, data)
}

func (e *Engine) queue(tx ledger.Transaction) error {
	if e.fatal != nil {
		return e.fatal
	}
	if err := tx.Verify(e.cfg.Ledger.Config()); err != nil {
		return err
	}
	if tx.Nonce != e.cfg.Ledger.Nonce(tx.Sender())+1 || tx.Amount > e.cfg.Ledger.Balance(tx.Sender()) {
		return errors.New("invalid next nonce or insufficient confirmed IBR")
	}
	for _, old := range e.state.Pending {
		if old.ID() == tx.ID() {
			return nil
		}
		if old.Sender() == tx.Sender() {
			return errors.New("sender already has a pending transaction")
		}
	}
	if len(e.state.Pending) >= ledger.MaxTransactionsPerBlock {
		return errors.New("pending queue full")
	}
	tx.PublicKey = append([]byte(nil), tx.PublicKey...)
	tx.Signature = append([]byte(nil), tx.Signature...)
	tx.Hosts = append([]ledger.HostWeight(nil), tx.Hosts...)
	e.state.Pending = append(e.state.Pending, tx)
	return nil
}

func (e *Engine) Submit(tx ledger.Transaction) error {
	if e.cfg.Ledger.Config().IsCommittee() {
		return errors.New("use certified committee payments")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pruneSettled()
	if tx.Kind == ledger.PriceVote {
		if err := e.cfg.Ledger.CheckVoteForSlot(tx, e.cfg.Ledger.Snapshot().LastSlot); err != nil {
			return err
		}
	}
	if tx.Kind != ledger.Transfer && tx.Kind != ledger.PrivateDelivery && tx.Kind != ledger.PriceVote {
		return errors.New("storage payments require a signed lease")
	}
	old := len(e.state.Pending)
	if err := e.queue(tx); err != nil {
		return err
	}
	if err := e.save(); err != nil {
		e.state.Pending = e.state.Pending[:old]
		return err
	}
	return nil
}

// Register pairs the payer's immutable fee recipients with their signed shard
// commitments. The network layer verifies each peer's wallet binding first.
func (e *Engine) Register(l Lease, tx ledger.Transaction) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pruneSettled()
	if !e.activeSigner() || e.excluded(l) {
		return errors.New("storage signer or participant is ineligible")
	}
	if err := l.Verify(e.cfg.Ledger.Config()); err != nil {
		return err
	}
	if _, retired := e.state.Retired[l.ID]; retired {
		return errors.New("storage lease is retired")
	}
	if e.cfg.Ledger.Config().IsCommittee() && l.AutoRepair {
		return errors.New("committee leases require owner-signed repair revisions")
	}
	if e.cfg.Ledger.Config().IsLab() {
		for _, a := range l.Assignments {
			if a.Address == l.Owner() {
				return errors.New("self-hosted data cannot earn lab rewards")
			}
		}
	}
	current := e.currentSlot()
	if l.Revision != 0 || l.EndSlot <= current || l.StartSlot > current+1 {
		return errors.New("new lease is expired, too far in the future, or already revised")
	}
	if !tx.MatchesStorageTerms(e.cfg.Ledger.Config(), l.LogicalBytes, l.UntilDeleted) || tx.ContractID != l.ID || tx.Sender() != l.Owner() || !sameWeights(tx.Hosts, l.Weights()) {
		return errors.New("payment does not match signed lease and quote")
	}
	if err := tx.Verify(e.cfg.Ledger.Config()); err != nil {
		return err
	}
	existing := false
	var existingEntry *leaseEntry
	for i, old := range e.state.Leases {
		if old.Lease.ID != l.ID {
			continue
		}
		if old.TrustedBootstrap || !sameSignedLease(old.Lease, l) {
			return errors.New("lease ID already registered with different signed content")
		}
		existing = true
		existingEntry = &e.state.Leases[i]
		break
	}
	if e.cfg.Ledger.HasConfirmedContract(l.ID) {
		return errors.New("lease ID was already paid")
	}
	if !existing {
		total := len(l.Assignments)
		for _, entry := range e.state.Leases {
			total += len(entry.assignments())
		}
		if total > MaxAssignments {
			return errors.New("active proof workload capacity reached")
		}
	}
	if !existing && len(e.state.Leases) >= MaxLeases {
		return errors.New("devnet lease limit reached")
	}
	// Retrying an acknowledged request after a lost response is harmless. The
	// matching transaction was signature-checked above and is already durable.
	for _, pending := range e.state.Pending {
		if existing && pending.ID() == tx.ID() {
			return nil
		}
	}
	price, err := e.cfg.Ledger.StoragePriceForTerm(l.LogicalBytes, l.UntilDeleted)
	if err != nil {
		return err
	}
	if tx.Amount != price {
		return errors.New(ledger.StoragePriceChanged)
	}
	if e.cfg.Ledger.Config().IsCommittee() && !e.canFund(l.Owner(), l.ID, tx.Amount) {
		return errors.New("storage fee exceeds funds available after reservations")
	}
	oldPending := len(e.state.Pending)
	if err = e.queue(tx); err != nil {
		return err
	}
	var priorReservation *UploadReservation
	if !existing {
		e.state.Leases = append(e.state.Leases, leaseEntry{Lease: cloneLease(l)})
	} else {
		priorReservation = existingEntry.Reservation
		existingEntry.Reservation = nil
	}
	if err = e.save(); err != nil {
		if existingEntry != nil {
			existingEntry.Reservation = priorReservation
		}
		e.state.Pending = e.state.Pending[:oldPending]
		if !existing {
			e.state.Leases = e.state.Leases[:len(e.state.Leases)-1]
		}
		return err
	}
	return nil
}

// RegisterTrustedBootstrap is an ADMINISTRATIVE LOCAL DEVNET operation.
// It is reached only through the explicit local validator desktop/CLI action
// or simulations, never a P2P RPC. It commits genuine ciphertext for ordinary
// first proof rounds before anyone owns IBR; this call itself issues no coins.
func (e *Engine) RegisterTrustedBootstrap(l Lease) error {
	if e.cfg.Ledger.Config().IsCommittee() {
		return errors.New("committee leases require a signed payment")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pruneSettled()
	if err := l.Verify(e.cfg.Ledger.Config()); err != nil {
		return err
	}
	if _, retired := e.state.Retired[l.ID]; retired {
		return errors.New("storage lease is retired")
	}
	for _, x := range e.state.Leases {
		if x.Lease.ID == l.ID {
			if x.TrustedBootstrap && sameSignedLease(x.Lease, l) {
				return nil
			}
			return errors.New("duplicate lease")
		}
	}
	if len(e.state.Leases) >= MaxLeases {
		return errors.New("lease limit reached")
	}
	e.state.Leases = append(e.state.Leases, leaseEntry{Lease: cloneLease(l), TrustedBootstrap: true})
	if err := e.save(); err != nil {
		e.state.Leases = e.state.Leases[:len(e.state.Leases)-1]
		return err
	}
	return nil
}

func (e *Engine) pruneSettled() {
	current := e.currentSlot()
	expired := map[string]bool{}
	for _, x := range e.state.Leases {
		if x.Lease.EndSlot <= current || e.cfg.Ledger.Banned(x.Lease.Owner()) {
			expired[x.Lease.ID] = true
		}
	}
	out := e.state.Pending[:0]
	for _, tx := range e.state.Pending {
		if e.cfg.Ledger.Banned(tx.Sender()) {
			continue
		}
		if tx.StorageTerm != 0 {
			price, err := e.cfg.Ledger.StoragePriceForTerm(tx.StorageBytes, tx.PermanentStorage())
			if err != nil || price != tx.Amount {
				continue
			}
		}
		if tx.Kind == ledger.PriceVote && tx.VoteWindow != e.cfg.Ledger.ActiveVoteWindow() {
			continue
		}
		if tx.Nonce > e.cfg.Ledger.Nonce(tx.Sender()) && !expired[tx.ContractID] {
			out = append(out, tx)
		}
	}
	clear(e.state.Pending[len(out):])
	e.state.Pending = out

	// At the E-th hour boundary, slot E-1 has just completed. A lease ending
	// at E still deserves that final proof round. Retain it until that slot is
	// settled, or until the clock has moved beyond the last eligible round.
	// The last-slot check is only needed at an expiring lease boundary.
	// Avoid copying the full ledger on each background verification pass.
	var snapshot ledger.State
	if len(expired) != 0 {
		snapshot = e.cfg.Ledger.Snapshot()
	}
	active := e.state.Leases[:0]
	for _, entry := range e.state.Leases {
		end := entry.Lease.EndSlot
		banned := e.cfg.Ledger.Banned(entry.Lease.Owner())
		remove := banned || end < current || (end == current && snapshot.HasBlocks && snapshot.LastSlot >= end-1)
		if !remove {
			active = append(active, entry)
		} else {
			r := e.archiveLease(entry)
			if banned {
				r.Revoked = true
				e.state.Retired[entry.Lease.ID] = r
			}
		}
	}
	clear(e.state.Leases[len(active):])
	e.state.Leases = active
}

func (e *Engine) currentSlot() uint64 {
	delta := e.cfg.Now().Unix() - e.cfg.Ledger.Config().GenesisTime
	if delta < 0 {
		return 0
	}
	return uint64(delta / e.cfg.Ledger.Config().SlotSeconds())
}

// Revise changes acknowledged placements after owner-driven repair. Original
// content, payer, and paid lease duration cannot change. The original upfront
// storage payment remains final; future proof rewards follow new assignments.
func (e *Engine) Revise(l Lease) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.pruneSettled()
	if !e.activeSigner() || e.excluded(l) {
		return errors.New("storage signer or participant is ineligible")
	}
	if err := l.Verify(e.cfg.Ledger.Config()); err != nil {
		return err
	}
	if l.EndSlot <= e.currentSlot() {
		return errors.New("lease expired")
	}
	for i, x := range e.state.Leases {
		old := x.Lease
		if old.ID != l.ID {
			continue
		}
		// A lost RPC acknowledgement must not strand an owner at a revision
		// already committed by the validator. Only the exact signed retry succeeds.
		if l.Revision == old.Revision && sameSignedLease(l, old) {
			if x.TrustedBootstrap || e.paidContract(old.ID, old.Owner()) {
				return nil
			}
			return errors.New("lease has no confirmed storage payment")
		}
		if old.AutoRepair || old.SpreadRoute != "" {
			return errors.New("delegated lease placements are managed within the signed contract")
		}
		if e.cfg.Ledger.Config().IsCommittee() {
			if l.AutoRepair || !slices.Equal(old.StandbyPeers, l.StandbyPeers) {
				return errors.New("committee replicas require owner signatures and the original standby policy")
			}
			for _, a := range l.Assignments {
				if a.Address == l.Owner() {
					return errors.New("cannot pay for own storage")
				}
			}
		}
		if old.Revision == ^uint64(0) || l.Revision != old.Revision+1 || l.Owner() != old.Owner() || l.LogicalBytes != old.LogicalBytes || l.StartSlot != old.StartSlot || l.EndSlot != old.EndSlot {
			return errors.New("invalid lease revision")
		}
		for _, tx := range e.state.Pending {
			if tx.ContractID == l.ID {
				return errors.New("wait for initial payment before revising placements")
			}
		}
		if !x.TrustedBootstrap && !e.paidContract(old.ID, old.Owner()) {
			return errors.New("lease has no confirmed storage payment")
		}
		original := map[string]string{}
		for _, a := range old.Assignments {
			original[a.Hash] = fmt.Sprintf("%s/%d", a.Root, a.Size)
		}
		revised := map[string]string{}
		for _, a := range l.Assignments {
			revised[a.Hash] = fmt.Sprintf("%s/%d", a.Root, a.Size)
		}
		if len(original) != len(revised) {
			return errors.New("revision changed stored content")
		}
		for h, r := range original {
			if revised[h] != r {
				return errors.New("revision changed stored content")
			}
		}
		if e.cfg.Ledger.Config().IsCommittee() && x.Original == nil {
			initial := cloneLease(old)
			e.state.Leases[i].Original = &initial
		}
		e.state.Leases[i].RepairHistory = mergeLocations(x.RepairHistory, old.Assignments)
		e.state.Leases[i].Lease = cloneLease(l)
		if err := e.save(); err != nil {
			e.state.Leases[i] = x
			return err
		}
		return nil
	}
	return errors.New("unknown lease")
}

func (e *Engine) paidContract(id, owner string) bool {
	return e.cfg.Ledger.StoragePaidBy(id, owner)
}

func sameSignedLease(a, b Lease) bool {
	return bytes.Equal(a.Signature, b.Signature) && bytes.Equal(a.signingBytes(), b.signingBytes())
}

func LatestCompletedSlot(cfg ledger.Config, now time.Time) (uint64, bool) {
	if now.Unix() < cfg.GenesisTime+cfg.SlotSeconds() {
		return 0, false
	}
	return uint64((now.Unix()-cfg.GenesisTime)/cfg.SlotSeconds() - 1), true
}

// PrepareCommitteeStorage constructs a candidate using this validator's own
// registered leases and fresh random Merkle challenges. It cannot issue funds.
func (e *Engine) PrepareCommitteeStorage(ctx context.Context, slot uint64) (ledger.Block, error) {
	var candidate ledger.Block
	if !e.cfg.Ledger.Config().IsCommittee() {
		return candidate, errors.New("not a committee ledger")
	}
	_, err := e.proofRound(ctx, e.cfg.Now(), slot, &candidate)
	return candidate, err
}
func (e *Engine) Tick(ctx context.Context, now time.Time) (Result, error) {
	if e.cfg.Ledger.Config().IsCommittee() {
		return Result{}, errors.New("committee proof rounds require quorum certification")
	}
	return e.proofRound(ctx, now, 0, nil)
}
func (e *Engine) proofRound(ctx context.Context, now time.Time, requestedSlot uint64, candidate *ledger.Block) (Result, error) {
	e.mu.Lock()
	if e.fatal != nil {
		err := e.fatal
		e.mu.Unlock()
		return Result{}, err
	}
	if !e.activeSigner() {
		e.mu.Unlock()
		return Result{}, errors.New("standby cannot propose a proof round")
	}
	if e.ticking {
		e.mu.Unlock()
		return Result{}, errors.New("proof round already running")
	}
	slot, ok := LatestCompletedSlot(e.cfg.Ledger.Config(), now)
	if !ok {
		e.mu.Unlock()
		return Result{}, errors.New("first hourly slot has not ended")
	}
	if candidate != nil {
		if requestedSlot > slot {
			e.mu.Unlock()
			return Result{}, errors.New("requested proof slot has not closed")
		}
		slot = requestedSlot
	}
	snapshot := e.cfg.Ledger.Snapshot()
	if snapshot.HasBlocks && (slot < snapshot.LastSlot || slot == snapshot.LastSlot && (candidate == nil || snapshot.ProofSlotSettled)) {
		e.mu.Unlock()
		return Result{}, errors.New("hour already settled")
	}
	e.pruneSettled()
	round := persisted{Version: ledger.ProtocolVersion, Leases: append([]leaseEntry(nil), e.state.Leases...), Pending: append([]ledger.Transaction(nil), e.state.Pending...)}
	e.ticking = true
	e.mu.Unlock()
	defer func() { e.mu.Lock(); e.ticking = false; e.mu.Unlock() }()
	roundLimit := 2 * time.Minute
	if e.cfg.Ledger.Config().IsLab() {
		roundLimit = 20 * time.Minute
	}
	ctx, cancelRound := context.WithTimeout(ctx, roundLimit)
	defer cancelRound()
	candidates := map[string]bool{}
	for _, tx := range round.Pending {
		if tx.Kind == ledger.StoragePayment {
			candidates[tx.ContractID] = true
		}
	}
	jobs := map[string]Assignment{}
	eligibleLeases := map[string]Lease{}
	active := map[string]bool{}
	for _, entry := range round.Leases {
		l := entry.Lease
		if slot < l.StartSlot || slot >= l.EndSlot || e.cfg.Ledger.Banned(l.Owner()) {
			continue
		}
		paid := e.cfg.Ledger.StoragePaid(l.ID)
		if !entry.TrustedBootstrap && !paid && !candidates[l.ID] {
			continue
		}
		l.Assignments = entry.assignments()
		eligibleLeases[l.ID] = l
		active[l.ID] = entry.TrustedBootstrap || paid
		for _, a := range l.Assignments {
			if e.cfg.Ledger.Banned(a.Address) {
				continue
			}
			key := a.PeerID + "/" + a.Hash
			if old, exists := jobs[key]; exists && (old.Root != a.Root || old.Size != a.Size || old.Address != a.Address) {
				return Result{}, errors.New("conflicting cross-lease host commitment")
			}
			jobs[key] = a
		}
	}
	if len(jobs) > MaxAssignments {
		return Result{}, errors.New("coordinator proof workload limit reached")
	}
	verified := map[string]bool{}
	result := Result{Slot: slot}
	// Each challenge is chosen after commitments, independently by crypto/rand.
	// This is a trusted devnet RNG, not a decentralized randomness beacon.
	type outcome struct {
		key   string
		valid bool
		err   error
	}
	queue := make(chan string)
	outcomes := make(chan outcome, len(jobs))
	var workers sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for key := range queue {
				a := jobs[key]
				valid, err := e.verifyAssignment(ctx, a)
				outcomes <- outcome{key, valid, err}
			}
		}()
	}
	go func() {
		defer close(queue)
		for key := range jobs {
			select {
			case queue <- key:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { workers.Wait(); close(outcomes) }()
	var proofErr error
	for o := range outcomes {
		verified[o.key] = o.valid
		if !o.valid {
			result.FailedAssignments++
		}
		if o.err != nil && proofErr == nil {
			proofErr = o.err
		}
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if proofErr != nil {
		return Result{}, proofErr
	}
	// New registrations can proceed during probes. Only the round's immutable
	// snapshot is settled; later submissions remain queued for the next hour.
	e.mu.Lock()
	defer e.mu.Unlock()
	txs := make([]ledger.Transaction, 0, len(round.Pending))
	for _, tx := range round.Pending {
		if tx.Kind == ledger.PriceVote && e.cfg.Ledger.CheckVoteForSlot(tx, slot) != nil {
			continue
		}
		if tx.Nonce != e.cfg.Ledger.Nonce(tx.Sender())+1 || tx.Amount > e.cfg.Ledger.Balance(tx.Sender()) {
			continue
		}
		if tx.Kind == ledger.StoragePayment {
			if e.cfg.Ledger.CheckStorageRateForSlot(tx, slot) != nil || e.state.Retired[tx.ContractID].Revoked {
				continue
			}
			l, exists := eligibleLeases[tx.ContractID]
			if !exists {
				continue
			}
			all := true
			for _, a := range l.Assignments {
				if !verified[a.PeerID+"/"+a.Hash] {
					all = false
					break
				}
			}
			if !all {
				continue
			}
			active[l.ID] = true
		}
		txs = append(txs, tx)
	}
	counted := map[string]bool{}
	byWallet := map[string]uint64{}
	for id, l := range eligibleLeases {
		if !active[id] || e.state.Retired[id].Revoked || e.cfg.Ledger.Banned(l.Owner()) {
			continue
		}
		for _, a := range l.Assignments {
			if e.cfg.Ledger.Banned(a.Address) {
				continue
			}
			key := a.PeerID + "/" + a.Hash
			if verified[key] && !counted[key] {
				counted[key] = true
				byWallet[a.Address] += uint64(a.Size)
				result.VerifiedBytes += uint64(a.Size)
			}
		}
	}
	if candidate != nil {
		for _, tx := range txs {
			if tx.Kind != ledger.StoragePayment {
				return Result{}, errors.New("unexpected transaction in committee proof round")
			}
		}
		if len(byWallet) == 0 {
			return Result{}, ErrNoVerifiedStorage
		}
		sort.Slice(txs, func(i, j int) bool { return txs[i].ID() < txs[j].ID() })
	}
	block, err := e.cfg.Ledger.MakeBlock(slot, txs, weights(byWallet))
	if err != nil {
		return Result{}, err
	}
	if candidate != nil {
		*candidate = block
		return result, nil
	}
	if err = block.Sign(e.cfg.Signer); err != nil {
		return Result{}, err
	}
	if e.cfg.LedgerPath != "" {
		err = e.cfg.Ledger.ApplyBlockAndSave(block, now, e.cfg.LedgerPath)
	} else {
		err = e.cfg.Ledger.ApplyBlock(block, now)
	}
	if err != nil {
		return Result{}, err
	}
	result.BlockHash = block.Hash()
	result.SettledTransactions = len(txs)
	e.pruneSettled()
	result.DeferredTransactions = len(e.state.Pending)
	if err = e.save(); err != nil {
		e.fatal = fmt.Errorf("coordinator state write failed; restart after fixing storage: %w", err)
		return result, e.fatal
	}
	return result, nil
}

// HasLabWork avoids writing an empty block every ten seconds in an idle lab.
// Normal hourly devnets do not use this optimization.
func (e *Engine) HasLabWork() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.state.Pending) > 0 {
		return true
	}
	current := e.currentSlot()
	for _, entry := range e.state.Leases {
		if entry.Lease.EndSlot >= current {
			return true
		}
	}
	return false
}

func (e *Engine) Pending() int { e.mu.Lock(); defer e.mu.Unlock(); return len(e.state.Pending) }

func cloneLease(l Lease) Lease {
	l.StandbyPeers = append([]string(nil), l.StandbyPeers...)
	l.OwnerPublicKey = append([]byte(nil), l.OwnerPublicKey...)
	l.Signature = append([]byte(nil), l.Signature...)
	l.Assignments = append([]Assignment(nil), l.Assignments...)
	for i := range l.Assignments {
		l.Assignments[i].Addresses = slices.Clone(l.Assignments[i].Addresses)
	}
	return l
}

type batchVerifier interface {
	RequestProofs(context.Context, string, string, []uint32) ([]proof.Proof, error)
}

func (e *Engine) verifyAssignment(ctx context.Context, a Assignment) (bool, error) {
	deadline, cancel := context.WithTimeout(ctx, ProofTimeout)
	defer cancel()
	if a.Size == 0 || a.Size > proof.MaxShardBytes || deadline.Err() != nil {
		return false, nil
	}
	count := (a.Size + proof.LeafSize - 1) / proof.LeafSize
	var indices [SamplesPerShard]uint32
	for i := range indices {
		n, err := rand.Int(rand.Reader, new(big.Int).SetUint64(uint64(count)))
		if err != nil {
			return false, err
		}
		indices[i] = uint32(n.Uint64())
	}
	valid := func(index uint32, p proof.Proof) bool {
		return p.Index == index && p.TotalBytes == a.Size && proof.Verify(a.Root, p)
	}
	if v, ok := e.cfg.Verifier.(batchVerifier); ok {
		challenges := indices
		openings, err := v.RequestProofs(deadline, a.PeerID, a.Hash, challenges[:])
		if err != nil || deadline.Err() != nil || len(openings) != len(indices) {
			return false, nil
		}
		for i, p := range openings {
			if !valid(indices[i], p) {
				return false, nil
			}
		}
		return deadline.Err() == nil, nil
	}
	for _, index := range indices {
		p, err := e.cfg.Verifier.RequestProof(deadline, a.PeerID, a.Hash, index)
		if err != nil || deadline.Err() != nil || !valid(index, p) {
			return false, nil
		}
	}
	return deadline.Err() == nil, nil
}
