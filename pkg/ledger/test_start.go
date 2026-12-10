package ledger

import (
	"errors"
	"sort"
	"time"

	"brivacoin.local/ibr/pkg/policy"
)

// Starter rules are opt-in, test-only and committed to genesis. Signing power
// never changes in response to a timeout, the number of peers, or a local flag.
func (c Config) validTestStarter() bool {
	if !policy.HasActivationBonus(c.ChainID) || len(c.CommitteeAddresses) != 3 {
		return false
	}
	i := sort.SearchStrings(c.CommitteeAddresses, c.TestStarter)
	return i < len(c.CommitteeAddresses) && c.CommitteeAddresses[i] == c.TestStarter
}

func (c Config) starterIndex() uint16 {
	return uint16(sort.SearchStrings(c.CommitteeAddresses, c.TestStarter))
}

func (l *Ledger) starterOpen() bool {
	return l.cfg.TestStarter != "" && l.state.WelcomeIssued < 2*WelcomeAmount
}

func (l *Ledger) StarterOpen() bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.starterOpen()
}

// The first certificate may issue one activation. Until a second activation is
// certified, subsequent single-seat blocks may attest only the original wallet's
// own allocated capacity. This is local test evidence, not a remote disk proof.
func (l *Ledger) starterBlock(b Block) bool {
	if l.state.Height == 0 {
		return b.WelcomeAddress != ""
	}
	if b.WelcomeAddress != "" || len(b.Transactions) != 0 || len(b.VerifiedHosts) != 1 || len(l.blocks) == 0 {
		return false
	}
	h := b.VerifiedHosts[0]
	return h.Address == l.blocks[0].WelcomeAddress && h.Bytes >= 5_000_000_000 && h.Bytes <= 16_000_000_000_000 && h.Bytes%1_000_000_000 == 0 && b.Slot < l.cfg.TerminalSlots()
}

// Both phases of the joint round must intersect every prior one-seat ballot.
// The second distinct welcome is the irreversible on-chain phase transition.
func (l *Ledger) CheckCommitteePromises(height uint64, parent string, ballot uint64, promises []Promise) (string, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.checkCommitteePromisesLocked(height, parent, ballot, promises)
}
func (l *Ledger) checkCommitteePromisesLocked(height uint64, parent string, ballot uint64, promises []Promise) (string, error) {
	required, err := l.activeConfigLocked().CheckPromises(height, parent, ballot, promises)
	if err != nil || !l.starterOpen() {
		return required, err
	}
	for _, p := range promises {
		if p.Member == l.cfg.starterIndex() {
			return required, nil
		}
	}
	return "", errors.New("startup handover requires a promise from the first signer")
}

// AttestStarter is used locally, never by the remote committee RPC. It uses the
// same locked durable ballot journal as joint rounds, including crash recovery.
func (v *Voter) AttestStarter(candidate Block, now time.Time) (Block, error) {
	var zero Block
	if v.l.cfg.TestStarter == "" || v.w.Address() != v.l.cfg.TestStarter {
		return zero, errors.New("not the designated first test signer")
	}
	ballot, err := v.NextBallot(v.Promised())
	if err != nil {
		return zero, err
	}
	p, prior, err := v.Prepare(candidate.Height, candidate.PreviousHash, ballot)
	if err != nil {
		return zero, err
	}
	if prior != nil {
		candidate = *prior
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.file == nil {
		return zero, errors.New("voter closed")
	}
	v.l.mu.RLock()
	defer v.l.mu.RUnlock()
	allowed := v.l.starterOpen() && v.l.starterBlock(candidate)
	if !allowed {
		return zero, errors.New("a full committee is required for this block")
	}
	a, err := v.acceptLocked(candidate, now, ballot, p.AcceptedHash)
	if err != nil {
		return zero, err
	}
	candidate.Certificate = []Attestation{a}
	return candidate, nil
}
