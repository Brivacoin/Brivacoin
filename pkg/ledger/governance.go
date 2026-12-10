// Storage-price votes are replayed from signed blocks and signed host votes.
// The current test ledger attests storage proofs through its configured signer.
package ledger

import (
	"errors"
	"math"
	"math/big"
	"math/bits"
	"sort"
	"time"

	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

// MinimumCommunityVoters counts distinct eligible signing wallets in a pair
// price window. It does not establish that owners are different people.
const MinimumCommunityVoters = 100
const PriceVote = "storage_price_vote"
const StoragePriceChanged = "storage price changed; request a new quote"
const upfrontStorageRate Amount = 5 * AtomsPerIBR
const initialStorageRate Amount = AtomsPerIBR / 2
const maxStorageRate Amount = 10000 * AtomsPerIBR
const storageUnitBytes uint64 = 100_000_000_000

type votingSchedule struct {
	first, period, duration, lookback, minimumRounds uint64
	minimumVoters int
}

func schedule(cfg Config) votingSchedule {
	if !cfg.OneTimeStorage() && cfg.IsLab() && !policy.IsPublicBeta(cfg.ChainID) {
		return votingSchedule{policy.LabSlotsPerEpoch, policy.LabSlotsPerEpoch / 2, 3, 4, 2, 2}
	}
	minimum := 2
	if cfg.PairNetwork() {
		minimum = MinimumCommunityVoters
	}
	hour := uint64(SecondsPerSlot / cfg.SlotSeconds())
	return votingSchedule{10 * 365 * 24 * hour, 5 * 365 * 24 * hour, 30 * 24 * hour, 30 * 24 * hour, 24, minimum}
}

// window returns the current open window or the next window, in protocol slots.
func (s votingSchedule) window(slot uint64) (uint64, bool) {
	if slot < s.first {
		return s.first, false
	}
	elapsed := slot - s.first
	start := s.first + elapsed/s.period*s.period
	if slot-start < s.duration {
		return start, true
	}
	return start + s.period, false
}

type priceState struct {
	Rate Amount
	Window uint64
	Weights map[string]*big.Int
	Votes map[string]Amount
	PreviousRate Amount
	PreviousVoters int
	PreviousEligibleHosts int
	PreviousParticipationBps uint64
	PreviousProposedPrice Amount
	Result string
	LastClosed uint64
}

func (p priceState) clone() priceState {
	if p.Window != 0 {
		// An open window shares its immutable proof snapshot across blocks.
		votes := make(map[string]Amount, len(p.Votes))
		for a, v := range p.Votes {
			votes[a] = v
		}
		p.Votes = votes
	}
	return p
}

func (p priceState) rate() Amount {
	if p.Rate == 0 {
		return initialStorageRate
	}
	return p.Rate
}

// Weight is historical KiB-rounds in the lookback _before_ the vote opens.
// Integer truncation never gives extra weight to split small contributions.
func eligibleWeights(blocks []Block, start uint64, s votingSchedule) map[string]*big.Int {
	rounds := make(map[string]uint64)
	weights := make(map[string]*big.Int)
	var increment big.Int
	for i := len(blocks)-1; i >= 0; i-- {
		b := blocks[i]
		if b.WelcomeAddress != "" || b.Slot >= start {
			continue
		}
		if start-b.Slot > s.lookback {
			break
		}
		for _, h := range b.VerifiedHosts {
			units := h.Bytes/1024
			if units == 0 {
				continue
			}
			rounds[h.Address]++
			if weights[h.Address] == nil {
				weights[h.Address] = new(big.Int)
			}
			weights[h.Address].Add(weights[h.Address], increment.SetUint64(units))
		}
	}
	for a := range weights {
		if rounds[a] < s.minimumRounds {
			delete(weights, a)
		}
	}
	return weights
}

func (p priceState) tally() (Amount, uint64) {
	total, cast := new(big.Int), new(big.Int)
	for _, w := range p.Weights {
		total.Add(total, w)
	}
	type entry struct {
		price Amount
		weight *big.Int
	}
	rows := make([]entry, 0, len(p.Votes))
	for a, price := range p.Votes {
		w := p.Weights[a]
		rows = append(rows, entry{price, w})
		cast.Add(cast, w)
	}
	if total.Sign() == 0 || cast.Sign() == 0 {
		return 0, 0
	}
	sort.Slice(rows, func(i, j int) bool {
		return rows[i].price < rows[j].price
	})
	ratio := new(big.Int).Mul(cast, big.NewInt(10_000))
	ratio.Quo(ratio, total)
	half := new(big.Int).Add(cast, big.NewInt(1))
	half.Rsh(half, 1)
	cumulative := new(big.Int)
	for _, r := range rows {
		cumulative.Add(cumulative, r.weight)
		if cumulative.Cmp(half) >= 0 {
			return r.price, ratio.Uint64()
		}
	}
	return 0, 0
}

func (p *priceState) advance(s votingSchedule, slot uint64, blocks []Block) {
	next, open := s.window(slot)
	if p.Window != 0 && (!open || p.Window != next) {
		voted, participation := p.tally()
		p.LastClosed, p.PreviousRate = p.Window, p.rate()
		p.PreviousVoters, p.PreviousEligibleHosts = len(p.Votes), len(p.Weights)
		p.PreviousProposedPrice, p.PreviousParticipationBps = voted, participation
		p.Result = "Quorum not reached"
		if participation >= 5000 && len(p.Votes) >= max(2, s.minimumVoters) {
			p.Rate = voted
			p.Result = "Approved"
		}
		p.Window, p.Weights, p.Votes = 0, nil, nil
	}
	if next > s.first {
		previous := next-s.period
		if p.LastClosed < previous {
			// No confirmed settlement opened this already-ended window.
			p.LastClosed = previous
			p.PreviousRate = p.rate()
			p.PreviousVoters, p.PreviousEligibleHosts = 0, 0
			p.PreviousProposedPrice, p.PreviousParticipationBps = 0, 0
			p.Result = "Quorum not reached"
		}
	}
	if open && p.Window == 0 {
		p.Window = next
		p.Weights = eligibleWeights(blocks, next, s)
		p.Votes = make(map[string]Amount)
	}
}

func (p priceState) bounds() (Amount, Amount) {
	current := p.rate()
	step := current/4
	low, high := current-step, current+step
	if high > maxStorageRate {
		high = maxStorageRate
	}
	return low, high
}

func (p priceState) checkVote(tx Transaction) error {
	if p.Window == 0 || p.Window != tx.VoteWindow {
		return errors.New("voting window has changed or is closed")
	}
	if p.Weights[tx.Sender()] == nil {
		return errors.New("wallet lacks verified storage in the eligibility period")
	}
	if _, exists := p.Votes[tx.Sender()]; exists {
		return errors.New("this wallet already voted in this window")
	}
	low, high := p.bounds()
	if tx.VotePrice < low || tx.VotePrice > high {
		return errors.New("proposed storage price is outside this window's allowed range")
	}
	return nil
}

func NewPriceVote(cfg Config, w *wallet.Wallet, price Amount, window, nonce uint64) (Transaction, error) {
	if err := validateConfig(cfg); err != nil {
		return Transaction{}, err
	}
	tx := Transaction{
		Version: ProtocolVersion, GenesisID: GenesisID(cfg), ChainID: cfg.ChainID,
		Kind: PriceVote, Nonce: nonce, VoteWindow: window, VotePrice: price,
	}
	err := tx.Sign(w)
	return tx, err
}

// CheckVoteForSlot also lets the mempool discard an expired signed vote at the
// proposed block slot. Replay performs the same checks on the real block.
func (l *Ledger) CheckVoteForSlot(tx Transaction, slot uint64) error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	window, open := schedule(l.cfg).window(slot)
	if !open || window != tx.VoteWindow {
		return errors.New("voting window has changed or is closed")
	}
	return l.state.governance.checkVote(tx)
}

// MonthlyStoragePrice remains available to existing callers.
func (l *Ledger) MonthlyStoragePrice(size uint64) (Amount, error) {
	return l.StoragePrice(size)
}

// StorageUnitRate returns the confirmed price per 100 decimal GB.
func (l *Ledger) StorageUnitRate() Amount {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.state.governance.rate()
}

// StoragePrice quotes the governed rate and billing term of the selected genesis.
func (l *Ledger) StoragePrice(size uint64) (Amount, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return storageQuote(size, l.state.governance.rate())
}

func storageQuote(size uint64, rate Amount) (Amount, error) {
	if size > policy.MaxFileBytes || rate == 0 || rate > maxStorageRate {
		return 0, errors.New("invalid storage size or price")
	}
	hi, lo := bits.Mul64(size, uint64(rate))
	if hi >= storageUnitBytes {
		return 0, errors.New("storage quote overflow")
	}
	q, r := bits.Div64(hi, lo, storageUnitBytes)
	if r != 0 {
		q++
	}
	if q == 0 {
		q = 1
	}
	return Amount(q), nil
}

type PriceGovernance struct {
	CurrentPrice string `json:"currentPrice"`
	ProposedPrice string `json:"proposedPrice"`
	PreviousPrice string `json:"previousPrice"`
	PreviousWindowStartSlot uint64 `json:"previousWindowStartSlot"`
	PreviousVoters int `json:"previousVoters"`
	PreviousEligibleHosts int `json:"previousEligibleHosts"`
	PreviousParticipationBps uint64 `json:"previousParticipationBps"`
	PreviousProposedPrice string `json:"previousProposedPrice"`
	Result string `json:"result"`
	Status string `json:"status"`
	Eligible bool `json:"eligible"`
	Voted bool `json:"voted"`
	WindowStartSlot uint64 `json:"windowStartSlot"`
	WindowEndSlot uint64 `json:"windowEndSlot"`
	WindowOpensAt string `json:"windowOpensAt"`
	WindowClosesAt string `json:"windowClosesAt"`
	ConfirmedSlot uint64 `json:"confirmedSlot"`
	SecondsRemaining uint64 `json:"secondsRemaining"`
	ParticipationBps uint64 `json:"participationBps"`
	Voters int `json:"voters"`
	EligibleHosts int `json:"eligibleHosts"`
	MinPrice string `json:"minPrice"`
	MaxPrice string `json:"maxPrice"`
	ActivationSlot uint64 `json:"activationSlot"`
	Accelerated bool `json:"accelerated"`
}

// A settlement for slot N becomes valid at the end of slot N. A window
// changes state on confirmation of a block; these are its earliest UTC dates.
func voteSlotDate(cfg Config, slot uint64) string {
	seconds := cfg.SlotSeconds()
	if slot >= uint64((math.MaxInt64-cfg.GenesisTime)/seconds) {
		return ""
	}
	date := time.Unix(cfg.GenesisTime+int64(slot+1)*seconds, 0).UTC()
	if date.Year() > 9999 {
		return ""
	}
	return date.Format(time.RFC3339)
}

func (l *Ledger) PriceGovernance(address string) PriceGovernance {
	l.mu.RLock()
	defer l.mu.RUnlock()
	p := l.state.governance
	slot := l.state.LastSlot
	s := schedule(l.cfg)
	start, open := s.window(slot)
	end := start+s.duration
	median, participation := p.tally()
	low, high := p.bounds()
	result := PriceGovernance{
		CurrentPrice: FormatAmount(p.rate()), Result: p.Result, Status: "Locked",
		WindowStartSlot: start, WindowEndSlot: end, ConfirmedSlot: slot,
		WindowOpensAt: voteSlotDate(l.cfg, start), WindowClosesAt: voteSlotDate(l.cfg, end),
		PreviousWindowStartSlot: p.LastClosed, PreviousVoters: p.PreviousVoters, PreviousEligibleHosts: p.PreviousEligibleHosts,
		PreviousParticipationBps: p.PreviousParticipationBps,
		ParticipationBps: participation, Voters: len(p.Votes), EligibleHosts: len(p.Weights),
		MinPrice: FormatAmount(low), MaxPrice: FormatAmount(high),
		ActivationSlot: end, Accelerated: l.cfg.IsLab() && !policy.IsPublicBeta(l.cfg.ChainID),
	}
	target := start
	if open {
		target = end
		result.Status = "Open"
		result.Eligible = p.Weights[address] != nil
		_, result.Voted = p.Votes[address]
	}
	result.SecondsRemaining = (target-slot)*uint64(l.cfg.SlotSeconds())
	if median != 0 {
		result.ProposedPrice = FormatAmount(median)
	}
	if p.PreviousRate != 0 {
		result.PreviousPrice = FormatAmount(p.PreviousRate)
	}
	if p.PreviousProposedPrice != 0 {
		result.PreviousProposedPrice = FormatAmount(p.PreviousProposedPrice)
	}
	return result
}

func (l *Ledger) ActiveVoteWindow() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.state.governance.Window
}

// PriceWindowTransitionDue allows an otherwise idle signer to confirm an
// opening or closing without issuing empty blocks throughout the interval.
func (l *Ledger) PriceWindowTransitionDue(completedSlot uint64) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	s := schedule(l.cfg)
	previous, wasOpen := s.window(l.state.LastSlot)
	current, open := s.window(completedSlot)
	return completedSlot > l.state.LastSlot && (previous != current || wasOpen != open)
}
