package ledger

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"brivacoin.local/ibr/pkg/launchproof"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

const launchPrefix = policy.PublicBetaPrefix + "community-open-s1-"

const pairLaunchPrefix = policy.PublicBetaPrefix + "community-pair-v1-"

// The private bootstrap profile is unable to confirm any ledger operation.
func (c Config) FounderOnly() bool {
	return strings.HasPrefix(c.ChainID, pairLaunchPrefix+"f") && c.LaunchOperator() != ""
}

func pairLaunchName(id string) bool {
	suffix, ok := strings.CutPrefix(id, pairLaunchPrefix)
	if !ok || len(suffix) != 27 || (suffix[0] != 'f' && suffix[0] != 's') || (suffix[1] != '0' && suffix[1] != '1') || suffix[2] != '-' {
		return false
	}
	_, err := hex.DecodeString(suffix[3:])
	return err == nil && strings.ToLower(suffix) == suffix
}

// LaunchJournalID binds pre-network evidence to the actual founding signer,
// the protocol and the UTC start, independent of the yet-unknown second key.
// This domain never identifies a ledger, transaction, or post-launch receipt.
func LaunchJournalID(c Config) string {
	if !pairLaunchName(c.ChainID) || c.LaunchOperator() == "" {
		return GenesisID(c)
	}
	h := sha256.Sum256([]byte(fmt.Sprintf("IBR/initial-pair-operator/v1\x00%d\x00%s", c.GenesisTime, c.LaunchOperator())))
	return hex.EncodeToString(h[:])
}

// LaunchOperator returns the public address pinned in the original signed
// profile. A later committee rotation must never change the claimant.
func (c Config) LaunchOperator() string {
	if c.HourlyPayouts() && len(c.CommitteeAddresses) == 2 && pairLaunchName(c.ChainID) {
		return c.CommitteeAddresses[c.ChainID[len(pairLaunchPrefix)+1]-'0']
	}
	if !c.HourlyPayouts() || len(c.CommitteeAddresses) != 3 {
		return ""
	}
	suffix, ok := strings.CutPrefix(c.ChainID, launchPrefix)
	if !ok || len(suffix) != 26 || suffix[0] < '0' || suffix[0] > '2' || suffix[1] != '-' {
		return ""
	}
	if _, err := hex.DecodeString(suffix[2:]); err != nil {
		return ""
	}
	return c.CommitteeAddresses[suffix[0]-'0']
}

// The only transition out of genesis is a zero-value, quorum-certified
// boundary. The ledger never tries to infer isolation from a peer count.
// Thereafter only receipts for strictly earlier, complete hours can pay.
func (l *Ledger) LaunchProgress() (closed bool, cutoff, next uint64) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.cfg.LaunchOperator() == "" || l.state.Height > 0, l.state.LaunchHours, l.state.LaunchNext
}

func (c Config) latestLaunchSlot(now time.Time) (uint64, bool) {
	if now.Unix() < c.GenesisTime+c.SlotSeconds() {
		return 0, false
	}
	return uint64((now.Unix()-c.GenesisTime)/c.SlotSeconds() - 1), true
}

// Recovery of a previously accepted proposal and replay of certified history
// must still work years later. Fresh approvals require a recent boundary.
func (l *Ledger) checkLaunchFreshness(b Block, now time.Time) error {
	if b.Launch != nil && b.Height == 1 {
		latest, ok := l.cfg.latestLaunchSlot(now)
		if !ok || b.Slot > latest || latest-b.Slot > 12 {
			return errors.New("launch boundary is not recent")
		}
	}
	return nil
}

// MakeLaunchBlock constructs an unsigned proposal. No local action, including
// writing a journal or building this block, can create a spendable balance.
func (l *Ledger) MakeLaunchBlock(page launchproof.Page, now time.Time) (Block, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.cfg.LaunchOperator() == "" || !page.ShapeOK() || (l.state.Height == 0) != page.Empty() {
		return Block{}, errors.New("unexpected launch proposal")
	}
	slot := l.state.LastSlot
	if l.state.Height == 0 {
		var ok bool
		slot, ok = l.cfg.latestLaunchSlot(now)
		if !ok {
			return Block{}, errors.New("first slot not yet complete")
		}
	}
	copyPage := page.Clone()
	b := Block{Version: ProtocolVersion, ChainID: l.cfg.ChainID, Height: l.state.Height + 1,
		PreviousHash: l.state.Tip, Slot: slot, RewardIndex: l.state.RewardedSlots, Launch: &copyPage}
	if err := l.validateProposalLocked(b, now); err != nil {
		return Block{}, err
	}
	return b, nil
}

// A single page may pass through prepare, accept and finalization repeatedly.
// Memoize only successful cryptographic verification, never the ledger state
// transition or the committee's votes. Scope the cache to one ledger instance.
type launchCheck struct {
	mu           sync.Mutex
	valid        bool
	digest       [32]byte
	next, cutoff uint64
}

func (l *Ledger) checkLaunchPage(page launchproof.Page, operator string) error {
	cache := &l.launchCheck
	digest := page.Digest()
	next, cutoff := l.state.LaunchNext, l.state.LaunchHours
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.valid && cache.digest == digest && cache.next == next && cache.cutoff == cutoff {
		return nil
	}
	if err := page.Validate(LaunchJournalID(l.cfg), l.cfg.GenesisTime, operator, next, cutoff); err != nil {
		return err
	}
	cache.valid, cache.digest, cache.next, cache.cutoff = true, digest, next, cutoff
	return nil
}

func (l *Ledger) applyLaunch(b Block, now time.Time) (State, map[string]Amount, error) {
	operator := l.cfg.LaunchOperator()
	if operator == "" || (l.state.Height == 0) != b.Launch.Empty() {
		return State{}, nil, errors.New("missing or repeated launch boundary")
	}
	latest, ok := l.cfg.latestLaunchSlot(now)
	if !ok || b.Slot > latest {
		return State{}, nil, errors.New("launch slot is not complete")
	}
	next := cloneState(l.state)
	payouts := map[string]Amount{}
	if l.state.Height == 0 {
		// Leave the boundary slot eligible for the first ordinary proof.
		// Its entire hour is excluded from historical issuance.
		next.LaunchHours = b.Slot / policy.PublicBetaSlotsPerHour
		next.LastPaidHour = next.LaunchHours
		next.governance.advance(schedule(l.cfg), b.Slot, l.blocks)
		next.LastSlot = b.Slot
		next.HasBlocks = true
	} else {
		if b.Slot != l.state.LastSlot || l.state.Accounts[b.Launch.Recipient].Banned {
			return State{}, nil, errors.New("invalid launch slot or suspended recipient")
		}
		if l.cfg.PairNetwork() && len(b.Launch.Records) > 0 && b.Launch.Records[0].Hour >= l.state.LaunchHours {
			if err := l.checkGapPage(*b.Launch, &next, payouts); err != nil {
				return State{}, nil, err
			}
			next.Height, next.Tip = b.Height, b.Hash()
			return next, payouts, nil
		}
		if l.state.Accounts[operator].Banned {
			return State{}, nil, errors.New("invalid launch slot or suspended participant")
		}
		if err := l.checkLaunchPage(*b.Launch, operator); err != nil {
			return State{}, nil, err
		}
		if err := next.creditLaunch(*b.Launch, payouts); err != nil {
			return State{}, nil, err
		}
	}
	next.Height, next.Tip = b.Height, b.Hash()
	return next, payouts, nil
}

// Historical receipts draw exclusively from the corresponding expired
// calendar budgets. They do not constitute paid storage for an election or
// governance vote, and cannot disturb a pending current-hour proof or accrual.
func (s *State) creditLaunch(page launchproof.Page, payouts map[string]Amount) error {
	if len(page.Records) == 0 || !wallet.ValidateAddress(page.Recipient) {
		return errors.New("missing launch receipts or recipient")
	}
	cursor := s.LaunchNext
	var total Amount
	for _, r := range page.Records {
		if r.Hour < cursor || r.Hour >= s.LaunchHours || r.Hour >= TerminalRewardSlots {
			return errors.New("launch hour repeated or outside closed period")
		}
		total += HourlyEmission(r.Hour)
		cursor = r.Hour + 1
	}
	if s.Minted > MaxSupply || total > MaxSupply-s.Minted || s.WelcomeIssued > s.Minted || s.Minted-s.WelcomeIssued+total > ProofBudget || s.Burned > s.Minted {
		return errors.New("launch issuance exceeds remaining budget")
	}
	if err := creditPayout(s, page.Recipient, total, payouts); err != nil {
		return err
	}
	s.Minted += total
	s.Circulating = s.Minted - s.Burned
	s.LaunchNext = cursor
	return nil
}

// GapProgress returns a cursor separate from the pre-network journal.
// Only hours strictly earlier than a certified tip can ever be redeemed.
func (l *Ledger) GapProgress() (next, cutoff uint64) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.gapProgressLocked()
}

func (l *Ledger) gapProgressLocked() (next, cutoff uint64) {
	if !l.cfg.PairNetwork() || l.cfg.LaunchOperator() == "" || l.state.Height == 0 {
		return 0, 0
	}
	return max(l.state.LaunchHours+1, l.state.GapNext), min(l.state.LastSlot/policy.PublicBetaSlotsPerHour, TerminalRewardSlots)
}

// A welcome grant references the upcoming slot, without advancing the chain
// clock. Treat it as activity at the previously settled slot to keep ordering.
func (l *Ledger) quietHourLocked(h uint64, key []byte) bool {
	if h >= TerminalRewardSlots {
		return false
	}
	hourOf := func(b Block) uint64 {
		n := b.Slot
		if b.WelcomeAddress != "" && n > 0 {
			n--
		}
		return n / policy.PublicBetaSlotsPerHour
	}
	i := sort.Search(len(l.blocks), func(i int) bool { return hourOf(l.blocks[i]) >= h })
	if i == 0 || (i < len(l.blocks) && hourOf(l.blocks[i]) == h) {
		return false
	}
	_, member := l.configAtParentLocked(uint64(i) + 1).CommitteeIndex(key)
	return member && !l.state.Accounts[wallet.AddressFromPublicKey(key)].Banned
}

// GapEligible reports observed historical inactivity, never proof of being
// the only online node. During an open outage it serves as a UI estimate.
func (l *Ledger) GapEligible(h uint64, key []byte) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	next, _ := l.gapProgressLocked()
	return next > 0 && h >= next && l.quietHourLocked(h, key)
}

func (l *Ledger) checkGapPage(p launchproof.Page, s *State, payouts map[string]Amount) error {
	next, cutoff := l.gapProgressLocked()
	if next >= cutoff || !p.ShapeOK() || p.Empty() {
		return errors.New("no completed quorum gap")
	}
	for _, r := range p.Records {
		if r.Hour < next || r.Hour >= cutoff || !l.quietHourLocked(r.Hour, p.Operator) {
			return errors.New("hour already claimed, active, or signer ineligible")
		}
	}
	if err := p.Validate(GenesisID(l.cfg), l.cfg.GenesisTime, wallet.AddressFromPublicKey(p.Operator), next, cutoff); err != nil {
		return err
	}
	// Use the same bounded calendar-budget accounting, retaining an independent
	// cursor so an earlier batch of launch receipts can still be submitted.
	originalNext, originalLimit := s.LaunchNext, s.LaunchHours
	s.LaunchNext, s.LaunchHours = next, cutoff
	if err := s.creditLaunch(p, payouts); err != nil {
		return err
	}
	s.GapNext = s.LaunchNext
	s.LaunchNext, s.LaunchHours = originalNext, originalLimit
	return nil
}

// LastSettlementTime identifies the end of the latest confirmed slot. It is
// only a scheduling hint for clients and cannot itself authorize a payout.
func (l *Ledger) LastSettlementTime() time.Time {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return time.Unix(l.cfg.GenesisTime+int64(l.state.LastSlot+1)*l.cfg.SlotSeconds(), 0).UTC()
}
