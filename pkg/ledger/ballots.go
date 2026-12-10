// Each ballot has one proposer and every proposer persists its counter before
// contacting acceptors. A quorum of promises constrains the next proposal to
// the value with the greatest accepted ballot in that quorum.
package ledger

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"math"
	"time"

	"brivacoin.local/ibr/internal/localfs"
)

const ballotStride = 32

func BallotMember(b uint64) uint16 { return uint16(b % ballotStride) }
func (c Config) ballotStride() uint64 {
	if c.PairNetwork() {
		return maxCommitteeMembers
	}
	return ballotStride
}
func (c Config) BallotMember(b uint64) uint16 { return uint16(b % c.ballotStride()) }
func (c Config) validBallot(b uint64) bool {
	return b >= c.ballotStride() && int(c.BallotMember(b)) < c.CommitteeSize()
}

type Promise struct {
	Member         uint16 `json:"member"`
	PublicKey      []byte `json:"public_key"`
	Height         uint64 `json:"height"`
	Parent         string `json:"parent"`
	Ballot         uint64 `json:"ballot"`
	AcceptedBallot uint64 `json:"accepted_ballot"`
	AcceptedHash   string `json:"accepted_hash,omitempty"`
	Signature      []byte `json:"signature"`
}

func (p Promise) message(genesis string) []byte {
	w := newCanonical("IBR/committee/v2/promise")
	w.str(genesis)
	w.u64(uint64(p.Member))
	w.u64(p.Height)
	w.str(p.Parent)
	w.u64(p.Ballot)
	w.u64(p.AcceptedBallot)
	w.str(p.AcceptedHash)
	return w.Bytes()
}

func (r voteRecord) valid(cfg Config) bool {
	if r.Allocated != 0 && (!cfg.validBallot(r.Allocated) || cfg.BallotMember(r.Allocated) != r.Member) {
		return false
	}
	if r.Height == 0 {
		return r.Parent == "" && r.Promised == 0 && r.Accepted == 0 && r.Hash == "" && r.Proposal.Height == 0
	}
	if !validHash(r.Parent) || !cfg.validBallot(r.Promised) {
		return false
	}
	if r.Accepted == 0 {
		return r.Hash == "" && r.Proposal.Height == 0
	}
	return cfg.validBallot(r.Accepted) && r.Accepted <= r.Promised && validHash(r.Hash) && r.Proposal.Height == r.Height && r.Proposal.PreviousHash == r.Parent && r.Proposal.Hash() == r.Hash
}

func (v *Voter) persist(next voteRecord) error {
	data, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err = localfs.AtomicWrite(v.statePath, data); err != nil {
		return err
	}
	v.last = next
	return nil
}

func (v *Voter) NextBallot(floor uint64) (uint64, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.file == nil {
		return 0, errors.New("voter closed")
	}
	v.l.mu.RLock()
	defer v.l.mu.RUnlock()
	if err := v.requireActiveLocked(); err != nil {
		return 0, err
	}
	ballotStride := v.l.cfg.ballotStride()
	top := max(floor, v.last.Allocated, v.last.Promised) / ballotStride
	if top >= math.MaxUint64/ballotStride {
		return 0, errors.New("ballot overflow")
	}
	next := v.last
	next.Allocated = (top+1)*ballotStride + uint64(next.Member)
	if err := v.persist(next); err != nil {
		return 0, err
	}
	return next.Allocated, nil
}

func (v *Voter) Promised() uint64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.last.Promised
}

func (v *Voter) Prepare(height uint64, parent string, ballot uint64) (Promise, *Block, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.file == nil {
		return Promise{}, nil, errors.New("voter closed")
	}
	v.l.mu.RLock()
	defer v.l.mu.RUnlock()
	if err := v.requireActiveLocked(); err != nil {
		return Promise{}, nil, err
	}
	if !v.l.activeConfigLocked().validBallot(ballot) || height == 0 || height < v.last.Height || v.l.state.Height+1 != height || v.l.state.Tip != parent {
		return Promise{}, nil, errors.New("prepare does not extend current ledger")
	}
	next := v.last
	if height > next.Height {
		next.Height = height
		next.Parent = parent
		next.Hash = ""
		next.Proposal = Block{}
		next.Promised = 0
		next.Accepted = 0
	}
	if parent != next.Parent || ballot < next.Promised {
		return Promise{}, nil, errors.New("prepare preempted")
	}
	if ballot > next.Promised {
		next.Promised = ballot
		if err := v.persist(next); err != nil {
			return Promise{}, nil, err
		}
	}
	p := Promise{Member: next.Member, PublicKey: v.w.PublicKey(), Height: height, Parent: parent, Ballot: ballot, AcceptedBallot: next.Accepted, AcceptedHash: next.Hash}
	p.Signature = v.w.Sign(p.message(next.Genesis))
	if next.Accepted == 0 {
		return p, nil, nil
	}
	b := cloneBlock(next.Proposal)
	return p, &b, nil
}

func (c Config) VerifyPromise(p Promise) bool {
	index, ok := c.CommitteeIndex(p.PublicKey)
	return ok && index == p.Member && c.validBallot(p.Ballot) && p.Height > 0 && validHash(p.Parent) &&
		((p.AcceptedBallot == 0 && p.AcceptedHash == "") || (c.validBallot(p.AcceptedBallot) && p.AcceptedBallot <= p.Ballot && validHash(p.AcceptedHash))) &&
		ed25519.Verify(p.PublicKey, p.message(genesisHash(c)), p.Signature)
}

// CheckPromises returns the required previously accepted value, if any.
func (c Config) CheckPromises(height uint64, parent string, ballot uint64, promises []Promise) (string, error) {
	if !c.IsCommittee() || len(promises) < c.Quorum() || len(promises) > c.CommitteeSize() {
		return "", errors.New("prepare quorum unavailable")
	}
	var seen [maxCommitteeMembers]bool
	var highest uint64
	var required string
	for _, p := range promises {
		if p.Height != height || p.Parent != parent || p.Ballot != ballot || !c.VerifyPromise(p) || seen[p.Member] {
			return "", errors.New("invalid prepare quorum")
		}
		seen[p.Member] = true
		if p.AcceptedBallot > highest {
			highest = p.AcceptedBallot
			required = p.AcceptedHash
		} else if p.AcceptedBallot == highest && p.AcceptedHash != required {
			return "", errors.New("conflicting promises at same ballot")
		}
	}
	return required, nil
}

func (v *Voter) Accept(b Block, now time.Time, ballot uint64, promises []Promise) (Attestation, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.file == nil {
		return Attestation{}, errors.New("voter closed")
	}
	v.l.mu.RLock()
	defer v.l.mu.RUnlock()
	if err := v.requireActiveLocked(); err != nil {
		return Attestation{}, err
	}
	if cfg := v.l.activeConfigLocked(); cfg.Rotating() && !cfg.CheckApprovals(b) {
		return Attestation{}, errors.New("approval quorum required before accepting proposal")
	}
	required, err := v.l.checkCommitteePromisesLocked(b.Height, b.PreviousHash, ballot, promises)
	if err != nil {
		return Attestation{}, err
	}
	return v.acceptLocked(b, now, ballot, required)
}

func (v *Voter) acceptLocked(b Block, now time.Time, ballot uint64, required string) (Attestation, error) {
	id := b.Hash()
	if required != "" && id != required {
		return Attestation{}, errors.New("prepare quorum requires a previous proposal")
	}
	if required == "" {
		if err := v.l.checkLaunchFreshness(b, now); err != nil {
			return Attestation{}, err
		}
	}
	if err := v.l.validateProposalLocked(b, now); err != nil {
		return Attestation{}, err
	}
	next := v.last
	if b.Height < next.Height || (b.Height == next.Height && (next.Parent != b.PreviousHash || ballot < next.Promised || (ballot == next.Accepted && id != next.Hash))) {
		return Attestation{}, errors.New("vote preempted or equivocating proposer")
	}
	if b.Height != next.Height || ballot != next.Accepted {
		next.Height = b.Height
		next.Parent = b.PreviousHash
		next.Promised = ballot
		next.Accepted = ballot
		next.Hash = id
		next.Proposal = cloneBlock(b)
		if err := v.persist(next); err != nil {
			return Attestation{}, err
		}
	}
	return Attestation{Member: next.Member, PublicKey: v.w.PublicKey(), Ballot: ballot, Signature: v.w.Sign(committeeMessage(next.Genesis, b, ballot))}, nil
}
