package ledger

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"slices"
	"time"

	"brivacoin.local/ibr/pkg/wallet"
)

// RecoveryDelaySeconds is the minimum signed outage observation interval.
const RecoveryDelaySeconds = 24 * 60 * 60

type RecoveryProof struct {
	PublicKey []byte `json:"public_key"`
	Since     int64  `json:"since"`
	Start     []byte `json:"start"`
	Until     int64  `json:"until"`
	End       []byte `json:"end"`
}

// Recovery is an exceptional membership-only certificate. The journal binds
// two signed observations from every surviving incumbent to one parent. It
// cannot prove that a disjoint partition did not independently make progress.
type Recovery struct {
	Custody string          `json:"custody"`
	Members []string        `json:"members"`
	Proofs  []RecoveryProof `json:"proofs,omitempty"`
}

type recoveryJournal struct {
	Parent      string        `json:"parent"`
	Height      uint64        `json:"height"`
	Observation RecoveryProof `json:"observation"`
	Decision    []byte        `json:"decision,omitempty"`
}

func (p RecoveryProof) clone() RecoveryProof {
	p.PublicKey = bytes.Clone(p.PublicKey)
	p.Start = bytes.Clone(p.Start)
	p.End = bytes.Clone(p.End)
	return p
}
func (r Recovery) clone() *Recovery {
	r.Members = slices.Clone(r.Members)
	r.Proofs = slices.Clone(r.Proofs)
	for i := range r.Proofs {
		r.Proofs[i] = r.Proofs[i].clone()
	}
	return &r
}

func (r Recovery) decision() []byte {
	w := newCanonical("IBR/recovery/decision/v1")
	w.str(r.Custody)
	w.u64(uint64(len(r.Members)))
	for _, a := range r.Members {
		w.str(a)
	}
	return w.Bytes()
}

func (r Recovery) write(w *canonical) {
	w.str("IBR/recovery/evidence/v1")
	w.blob(r.decision())
	w.u64(uint64(len(r.Proofs)))
	for _, p := range r.Proofs {
		w.blob(p.PublicKey)
		w.u64(uint64(p.Since))
		w.blob(p.Start)
		w.u64(uint64(p.Until))
		w.blob(p.End)
	}
}

func (p RecoveryProof) begin(genesis, parent string, height uint64) []byte {
	w := newCanonical("IBR/recovery/start/v1")
	w.str(genesis)
	w.str(parent)
	w.u64(height)
	w.blob(p.PublicKey)
	w.u64(uint64(p.Since))
	return w.Bytes()
}
func (p RecoveryProof) finish(decision []byte) []byte {
	w := newCanonical("IBR/recovery/finish/v1")
	w.blob(p.Start)
	w.u64(uint64(p.Until))
	w.blob(decision)
	return w.Bytes()
}

func (b Block) recoveryOnly() bool {
	r := b.Recovery
	return r != nil && (Config{ChainID: b.ChainID}).PairNetwork() && b.Launch == nil && b.Penalty == nil && b.Rotation == nil &&
		b.WelcomeAddress == "" && len(b.Transactions)+len(b.VerifiedHosts)+len(b.OccupiedHosts)+len(b.Signature)+len(b.Approvals)+len(b.Certificate) == 0 &&
		len(r.Members) >= 2 && len(r.Members) <= maxCommitteeMembers && len(r.Proofs) == len(r.Members) && validHash(r.Custody)
}

func (r Recovery) validRoster(cfg Config) bool {
	if !cfg.PairNetwork() || !validHash(r.Custody) || len(r.Members) < 2 || len(r.Members) >= cfg.Quorum() {
		return false
	}
	current := cfg.addresses()
	for i, a := range r.Members {
		if i > 0 && r.Members[i-1] >= a {
			return false
		}
		if _, ok := slices.BinarySearch(current, a); !ok {
			return false
		}
	}
	return true
}

// LastSlot is a payment clock. A membership-only handover leaves that
// clock unchanged, so a second outage needs its own lower bound.
func (l *Ledger) outageFloorLocked() int64 {
	return max(l.state.recoveryTime, l.cfg.GenesisTime+int64(l.state.LastSlot+1)*l.cfg.SlotSeconds())
}

func (l *Ledger) applyRecovery(b Block, now time.Time) (State, map[string]Amount, error) {
	invalid := errors.New("invalid or premature recovery certificate")
	r := b.Recovery
	cfg := l.activeConfigLocked()
	if !b.recoveryOnly() || l.state.Height == 0 || b.Slot != l.state.LastSlot || !r.validRoster(cfg) {
		return State{}, nil, invalid
	}
	genesis, decision := genesisHash(cfg), r.decision()
	floor := l.outageFloorLocked()
	var last int64
	for i, p := range r.Proofs {
		if len(p.PublicKey) != ed25519.PublicKeySize || p.Since < floor || p.Until > now.Unix() || p.Until < p.Since || p.Until-p.Since < RecoveryDelaySeconds ||
			wallet.AddressFromPublicKey(p.PublicKey) != r.Members[i] ||
			!ed25519.Verify(p.PublicKey, p.begin(genesis, b.PreviousHash, b.Height), p.Start) ||
			!ed25519.Verify(p.PublicKey, p.finish(decision), p.End) {
			return State{}, nil, invalid
		}
		last = max(last, p.Until)
		if _, ok := cfg.CommitteeIndex(p.PublicKey); !ok {
			return State{}, nil, invalid
		}
	}
	next := cloneState(l.state)
	next.active = slices.Clone(r.Members)
	next.recoveryTime = last
	next.rotationHeight = b.Height
	next.rotationSlot = b.Slot
	next.Height = b.Height
	next.Tip = b.Hash()
	return next, map[string]Amount{}, nil
}

// MakeRecoveryBlock leaves all balances, payout clocks, and transaction state intact.
func (l *Ledger) MakeRecoveryBlock(parent string, r Recovery, now time.Time) (Block, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	b := Block{Version: ProtocolVersion, ChainID: l.cfg.ChainID, PreviousHash: parent, Height: l.state.Height + 1, Slot: l.state.LastSlot, RewardIndex: l.state.RewardedSlots, Recovery: r.clone()}
	if err := b.validateShape(); err != nil {
		return Block{}, err
	}
	if _, _, err := l.transition(b, now); err != nil {
		return Block{}, err
	}
	return b, nil
}

// Opening the same key on an older or divergent tip must not clear its fence.
func (v *Voter) checkOutageJournal(cfg Config) bool {
	j := v.last.Outage
	if j == nil {
		return true
	}
	if !cfg.PairNetwork() || j.Height == 0 || j.Height > v.l.state.Height+1 || !validHash(j.Parent) || j.Height == v.l.state.Height+1 && j.Parent != v.l.state.Tip {
		return false
	}
	p := j.Observation
	if p.Since < cfg.GenesisTime || !bytes.Equal(p.PublicKey, v.w.PublicKey()) || !ed25519.Verify(p.PublicKey, p.begin(v.last.Genesis, j.Parent, j.Height), p.Start) {
		return false
	}
	if len(j.Decision) == 0 {
		return p.Until == 0 && len(p.End) == 0
	}
	return p.Until >= p.Since && p.Until-p.Since >= RecoveryDelaySeconds && ed25519.Verify(p.PublicKey, p.finish(j.Decision), p.End)
}

func (v *Voter) recoveryLocked() bool {
	j := v.last.Outage
	return j != nil && len(j.Decision) > 0 && j.Height == v.l.state.Height+1 && j.Parent == v.l.state.Tip
}

// ObserveOutage runs only after an authenticated roster probe. The start
// observation is signed and persisted before the 24h timer can advance.
// A healthy quorum cancels an uncommitted timer. A recorded final vote
// fences ordinary votes at the same height even across process restarts.
func (v *Voter) ObserveOutage(parent string, lost bool, now time.Time) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.l.mu.RLock()
	defer v.l.mu.RUnlock()
	cfg := v.l.activeConfigLocked()
	if v.file == nil || !cfg.PairNetwork() || cfg.Quorum() <= 2 || v.l.state.Height == 0 || parent != v.l.state.Tip {
		return false, nil
	}
	if v.recoveryLocked() {
		return lost, nil
	}
	if err := v.requireActiveLocked(); err != nil {
		return false, err
	}
	next := v.last
	j := next.Outage
	if !lost {
		if j == nil {
			return false, nil
		}
		next.Outage = nil
		return false, v.persist(next)
	}
	h := v.l.state.Height + 1
	if j == nil || j.Parent != parent || j.Height != h {
		if now.Unix() < v.l.outageFloorLocked() {
			return false, nil
		}
		p := RecoveryProof{PublicKey: v.w.PublicKey(), Since: now.Unix()}
		p.Start = v.w.Sign(p.begin(next.Genesis, parent, h))
		next.Outage = &recoveryJournal{Parent: parent, Height: h, Observation: p}
		return false, v.persist(next)
	}
	p := j.Observation
	if !bytes.Equal(p.PublicKey, v.w.PublicKey()) || !ed25519.Verify(p.PublicKey, p.begin(next.Genesis, parent, h), p.Start) {
		return false, errors.New("corrupt recovery journal")
	}
	return now.Unix() >= p.Since && now.Unix()-p.Since >= RecoveryDelaySeconds && !(next.Accepted != 0 && next.Height >= h), nil
}

// SignRecovery never signs conflicting outcomes. Both the request and the
// persisted record refer to the exact next height of the current local ledger.
func (v *Voter) SignRecovery(parent string, r Recovery, now time.Time) (RecoveryProof, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.l.mu.RLock()
	defer v.l.mu.RUnlock()
	cfg := v.l.activeConfigLocked()
	j := v.last.Outage
	bad := errors.New("survivor decision not eligible at this tip")
	if v.file == nil || j == nil || parent != v.l.state.Tip || j.Parent != parent || j.Height != v.l.state.Height+1 || len(r.Proofs) != 0 ||
		!r.validRoster(cfg) || !slices.Contains(r.Members, v.w.Address()) || v.last.Accepted != 0 && v.last.Height >= j.Height {
		return RecoveryProof{}, bad
	}
	if _, ok := cfg.CommitteeIndex(v.w.PublicKey()); !ok {
		return RecoveryProof{}, bad
	}
	p := j.Observation
	if !bytes.Equal(p.PublicKey, v.w.PublicKey()) || now.Unix() < p.Since || now.Unix()-p.Since < RecoveryDelaySeconds || !ed25519.Verify(p.PublicKey, p.begin(v.last.Genesis, parent, j.Height), p.Start) {
		return RecoveryProof{}, bad
	}
	decision := r.decision()
	if len(j.Decision) > 0 {
		if !bytes.Equal(j.Decision, decision) || !ed25519.Verify(p.PublicKey, p.finish(decision), p.End) {
			return RecoveryProof{}, bad
		}
		return p.clone(), nil
	}
	p.Until = now.Unix()
	p.End = v.w.Sign(p.finish(decision))
	next := v.last
	next.Outage = &recoveryJournal{Parent: parent, Height: j.Height, Observation: p, Decision: decision}
	if err := v.persist(next); err != nil {
		return RecoveryProof{}, err
	}
	return p.clone(), nil
}
