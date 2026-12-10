package ledger

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
	"github.com/libp2p/go-libp2p/core/peer"
)

const (
	minimumValidatorBytes  = 1 << 20
	minimumValidatorRounds = 60
	rotationInterval       = 360
	validatorRecency       = 60
	successorCount         = 4
)

// PairNetwork scopes the community consensus version independently of older
// public tests. The configured founders are immutable even after handover.
func (c Config) PairNetwork() bool {
	return strings.HasPrefix(c.ChainID, policy.PublicBetaPrefix+"community-pair-v1-")
}
func (c Config) foundingSeats() int {
	if c.PairNetwork() {
		return 2
	}
	return 3
}
func (c Config) writeRotationRules(w *canonical) {
	if c.PairNetwork() {
		w.str("IBR/community/pair/strict-majority/v1")
		for _, n := range []uint64{2, maxCommitteeMembers, minimumValidatorRounds, rotationInterval, validatorRecency, MinimumPairBytes, MaximumPairBytes, pairReservationPercent, MinimumCommunityVoters, RecoveryDelaySeconds} {
			w.u64(n)
		}
		return
	}
	w.str("IBR/community-open/approval-quorum/rotation-and-penalty/v1")
	for _, n := range []uint64{minimumValidatorBytes, minimumValidatorRounds, rotationInterval, validatorRecency, successorCount} {
		w.u64(n)
	}
}
func (c Config) Rotating() bool {
	return c.PairNetwork() || strings.HasPrefix(c.ChainID, policy.PublicBetaPrefix+"community-open-")
}
func (c Config) addresses() []string {
	if len(c.active) > 0 {
		return c.active
	}
	return c.CommitteeAddresses
}

// ActiveAddresses returns the entire roster, including any disabled seat.
// Removing signing rights cannot lower the number of signatures required.
func (c Config) ActiveAddresses() []string {
	if len(c.Committee) > 0 {
		out := make([]string, len(c.Committee))
		for i, k := range c.Committee {
			out[i] = wallet.AddressFromPublicKey(k)
		}
		return out
	}
	return slices.Clone(c.addresses())
}
func (l *Ledger) activeConfigLocked() Config {
	c := l.cfg
	if c.Rotating() {
		c.active = l.state.active
		for i, address := range c.addresses() {
			if l.state.Accounts[address].Banned {
				c.bannedSeats[i/64] |= 1 << (i % 64)
			}
		}
	}
	return c
}

// Index only changes of authority, derived from the validated sequence.
// A commit for height H is checked against the roster BEFORE H, even if H
// was a handover or a penalty. No local choice of certificate subset matters.
type membership struct {
	height      uint64
	active      []string
	bannedSeats disabledSeats
}

func (l *Ledger) indexMembershipLocked() {
	cfg := l.activeConfigLocked()
	l.membership = append(l.membership, membership{l.state.Height, slices.Clone(cfg.active), cfg.bannedSeats})
}
func (l *Ledger) configAtParentLocked(height uint64) Config {
	cfg := l.cfg
	i := sort.Search(len(l.membership), func(i int) bool { return l.membership[i].height >= height })
	if i > 0 {
		m := l.membership[i-1]
		cfg.active = m.active
		cfg.bannedSeats = m.bannedSeats
	}
	return cfg
}

// Rotation is a block of its own, certified by the old roster. The first
// handover replaces the whole genesis roster. Pair rosters can then admit
// more eligible members or replace one seat. This never changes the genesis.
type Rotation struct {
	Candidates []Candidate `json:"candidates"`
	Remove     string      `json:"remove,omitempty"`
}
type Candidate struct {
	PublicKey []byte `json:"public_key"`
	PeerID    string `json:"peer_id"`
	Custody   string `json:"custody"`
	Signature []byte `json:"signature"`
}

func (a Candidate) Address() string {
	if len(a.PublicKey) != ed25519.PublicKeySize {
		return ""
	}
	return wallet.AddressFromPublicKey(a.PublicKey)
}
func (a Candidate) message(c Config, tip string) []byte {
	w := newCanonical("IBR/community-open/seat-consent/v1")
	w.str(genesisHash(c))
	w.str(tip)
	w.blob(a.PublicKey)
	w.str(a.PeerID)
	w.str(a.Custody)
	return w.Bytes()
}
func NewCandidate(w *wallet.Wallet, cfg Config, tip, peerID string, custody ...string) Candidate {
	if w == nil || len(custody) > 1 {
		return Candidate{}
	}
	digest := strings.Repeat("0", 64)
	if len(custody) > 0 {
		digest = custody[0]
	}
	a := Candidate{PublicKey: w.PublicKey(), PeerID: peerID, Custody: digest}
	a.Signature = w.Sign(a.message(cfg, tip))
	return a
}
func (a Candidate) validShape() bool {
	if len(a.PublicKey) != ed25519.PublicKeySize || len(a.Signature) != ed25519.SignatureSize || len(a.PeerID) > 128 || !validHash(a.Custody) {
		return false
	}
	id, e := peer.Decode(a.PeerID)
	return e == nil && id.String() == a.PeerID
}
func (a Candidate) Verify(cfg Config, tip string) bool {
	return cfg.Rotating() && validHash(tip) && a.validShape() && ed25519.Verify(a.PublicKey, a.message(cfg, tip), a.Signature)
}
func (r Rotation) write(w *canonical) {
	w.str("rotation/v1")
	w.str(r.Remove)
	w.u64(uint64(len(r.Candidates)))
	for _, a := range r.Candidates {
		w.blob(a.PublicKey)
		w.str(a.PeerID)
		w.str(a.Custody)
		w.blob(a.Signature)
	}
}
func (r Rotation) clone() *Rotation {
	r.Candidates = slices.Clone(r.Candidates)
	for i, a := range r.Candidates {
		r.Candidates[i].PublicKey = bytes.Clone(a.PublicKey)
		r.Candidates[i].Signature = bytes.Clone(a.Signature)
	}
	return &r
}
func (r Rotation) validShape(cfg Config) bool {
	if r.Remove == "" {
		if cfg.PairNetwork() && (len(r.Candidates) < 1 || len(r.Candidates) > maxCommitteeMembers) || !cfg.PairNetwork() && len(r.Candidates) != successorCount {
			return false
		}
	} else if !wallet.ValidateAddress(r.Remove) || len(r.Candidates) != 1 {
		return false
	}
	seen := map[string]bool{}
	for i, a := range r.Candidates {
		if !a.validShape() || seen[a.PeerID] || (i > 0 && r.Candidates[i-1].Address() >= a.Address()) {
			return false
		}
		seen[a.PeerID] = true
	}
	return true
}

func (l *Ledger) ValidatorProgress(address string) (rounds uint64, span uint64, recent bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.progressLocked(address)
}
func (l *Ledger) progressLocked(address string) (uint64, uint64, bool) {
	a := l.state.Accounts[address]
	return a.rounds, a.lastProof - a.firstProof, a.rounds > 0 && l.state.LastSlot >= a.lastProof && l.state.LastSlot-a.lastProof <= validatorRecency
}
func (l *Ledger) EligibleValidator(address string) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.eligibleLocked(address)
}
func (l *Ledger) eligibleLocked(address string) bool {
	a := l.state.Accounts[address]
	if !l.cfg.Rotating() || !a.Welcomed || a.Banned || slices.Contains(l.cfg.CommitteeAddresses, address) {
		return false
	}
	rounds, span, recent := l.progressLocked(address)
	return recent && rounds >= minimumValidatorRounds && span >= rotationInterval
}

// ReplaceableValidator protects an incumbent that missed a network probe
// but still has recent, certified storage proofs.
func (l *Ledger) ReplaceableValidator(address string) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.replaceableLocked(address)
}
func (l *Ledger) replaceableLocked(address string) bool {
	_, _, recent := l.progressLocked(address)
	return l.cfg.PairNetwork() && (!recent || l.state.Accounts[address].Banned) && slices.Contains(l.state.active, address)
}
func (l *Ledger) RotationReady() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.rotationReadyLocked()
}
func (l *Ledger) rotationReadyLocked() bool {
	return l.cfg.Rotating() && l.state.LastSlot >= l.state.rotationSlot && l.state.LastSlot-l.state.rotationSlot >= rotationInterval
}
func (l *Ledger) MakeRotationBlock(r Rotation) (Block, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	b := Block{Version: ProtocolVersion, ChainID: l.cfg.ChainID, PreviousHash: l.state.Tip, Height: l.state.Height + 1, Slot: l.state.LastSlot, RewardIndex: l.state.RewardedSlots, Rotation: r.clone()}
	if err := b.validateShape(); err != nil {
		return Block{}, err
	}
	if _, _, err := l.applyRotation(b, time.Now()); err != nil {
		return Block{}, err
	}
	return b, nil
}
func (l *Ledger) applyRotation(b Block, now time.Time) (State, map[string]Amount, error) {
	r := b.Rotation
	if !l.rotationReadyLocked() || b.Slot != l.state.LastSlot || b.PreviousHash != l.state.Tip || !r.validShape(l.cfg) || (!l.cfg.PairNetwork() && (l.state.rotationHeight == 0) != (r.Remove == "")) || now.Unix() < l.cfg.GenesisTime {
		return State{}, nil, errors.New("rotation not due or wrong handover phase")
	}
	active := l.activeConfigLocked().addresses()
	roster := make([]string, 0, successorCount)
	if l.cfg.PairNetwork() {
		if l.state.rotationHeight == 0 {
			if r.Remove != "" || len(r.Candidates) < 2 {
				return State{}, nil, errors.New("first handover needs at least two consenting successors")
			}
		} else {
			if r.Remove != "" && !l.replaceableLocked(r.Remove) {
				return State{}, nil, errors.New("replacement requires an inactive incumbent")
			}
			for _, address := range active {
				if address != r.Remove {
					roster = append(roster, address)
				}
			}
		}
	} else if r.Remove != "" {
		for _, address := range active {
			if address != r.Remove {
				roster = append(roster, address)
			}
		}
	}
	for _, a := range r.Candidates {
		address := a.Address()
		if !a.Verify(l.cfg, b.PreviousHash) || !l.eligibleLocked(address) || slices.Contains(active, address) {
			return State{}, nil, errors.New("ineligible or unsigned validator candidate")
		}
		roster = append(roster, address)
	}
	if l.cfg.PairNetwork() && (len(roster) < 2 || len(roster) > maxCommitteeMembers) || !l.cfg.PairNetwork() && len(roster) != successorCount {
		return State{}, nil, errors.New("rotation must remove an incumbent")
	}
	sort.Strings(roster)
	next := cloneState(l.state)
	next.active = roster
	next.rotationHeight = b.Height
	next.rotationSlot = b.Slot
	next.Height = b.Height
	next.Tip = b.Hash()
	return next, map[string]Amount{}, nil
}
