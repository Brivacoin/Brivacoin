package chainnet

import (
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"sort"
	"sync"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"github.com/libp2p/go-libp2p/core/peer"
)

// Replication requests give the leader a bounded list of eligible peers to
// contact even when many unrelated observers are connected. These are only
// routing hints. Each candidate must still consent to this exact parent.
type rotationState struct {
	// An outgoing voter must not acknowledge a second custody state after
	// accepting the snapshot. Readers are writes to the local engine only,
	// never peer discovery or network I/O.
	custody sync.RWMutex
	mu      sync.Mutex
	standby map[string]time.Time
}

func (r *rotationState) remember(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.standby == nil {
		r.standby = make(map[string]time.Time)
	}
	if _, ok := r.standby[id]; !ok && len(r.standby) >= 24 {
		oldest := ""
		for k, t := range r.standby {
			if oldest == "" || t.Before(r.standby[oldest]) {
				oldest = k
			}
		}
		delete(r.standby, oldest)
	}
	r.standby[id] = time.Now()
}

func (s *Service) rotationTargets(members []member) []member {
	s.rotation.mu.Lock()
	defer s.rotation.mu.Unlock()
	seen := map[string]bool{s.Node.ID(): true}
	for _, m := range members {
		seen[m.id] = true
	}
	var targets []member
	for raw, t := range s.rotation.standby {
		id, err := peer.Decode(raw)
		if time.Since(t) > 3*time.Minute || err != nil || len(s.Node.Host().Network().ConnsToPeer(id)) == 0 {
			delete(s.rotation.standby, raw)
			continue
		}
		if !seen[raw] {
			targets = append(targets, member{id: raw})
			seen[raw] = true
		}
	}
	for _, m := range s.connectedCandidates() {
		if !seen[m.id] {
			targets = append(targets, m)
		}
	}
	return targets
}

func (s *Service) answerCandidacy(r request, remote string) response {
	cfg := s.Ledger.Config()
	if !cfg.Rotating() || r.Organizer == nil || !r.Organizer.Verify(remote, GenesisID(cfg)) {
		return response{Error: "candidate request requires an authenticated organizer"}
	}
	if _, ok := cfg.CommitteeIndex(r.Organizer.PublicKey); !ok {
		return response{Error: "candidate request requires an active validator"}
	}
	s.committeeMu.Lock()
	standby := s.voter != nil && s.committeeSigner != nil && s.committeeSigner.Address() == s.wallet.Address()
	s.committeeMu.Unlock()
	if !standby || s.ActiveValidator() || s.Engine == nil || !s.Ledger.RotationReady() || !s.Ledger.EligibleValidator(s.wallet.Address()) || r.ParentHash != s.Ledger.Tip() {
		return response{Error: "standby not eligible at this parent"}
	}
	digest := s.Engine.CustodyDigest()
	if digest == "" || r.ParentHash != s.Ledger.Tip() {
		return response{Error: "standby state unavailable"}
	}
	c := ledger.NewCandidate(s.wallet, cfg, r.ParentHash, s.Node.ID(), digest)
	return response{Candidate: &c}
}

// Each voter checks local custody independently before endorsing a handover.
// Replaying a finalized certificate does not require the old peers to be online.
func (s *Service) checkHandover(b ledger.Block) error {
	if s.Engine == nil || b.Rotation == nil {
		return errors.New("handover requires replicated custody")
	}
	digest := s.Engine.CustodyDigest()
	if digest == "" {
		return errors.New("cannot verify local custody")
	}
	for _, c := range b.Rotation.Candidates {
		if c.Custody != digest {
			return errors.New("candidate custody not synchronized")
		}
		id, err := peer.Decode(c.PeerID)
		if err != nil || len(s.Node.Host().Network().ConnsToPeer(id)) == 0 {
			return errors.New("candidate not connected")
		}
	}
	return nil
}

// Prefer an unresponsive seat. If all members responded, vary the outgoing
// seat with the parent so one index is not permanently privileged.
func outgoingSeat(addrs []string, members []member, tip string) string {
	connected := map[uint16]bool{}
	for _, m := range members {
		connected[m.index] = true
	}
	for i, addr := range addrs {
		if !connected[uint16(i)] {
			return addr
		}
	}
	return addrs[int(sha256.Sum256([]byte(tip))[0])%len(addrs)]
}

// RotateValidators runs maintenance only when eligible volunteers are present.
// Signing authority changes on commit, never during discovery or pre-sync.
func (s *Service) RotateValidators(ctx context.Context) error {
	cfg := s.Ledger.Config()
	if !cfg.Rotating() || !s.ActiveValidator() || s.Engine == nil || !s.Ledger.RotationReady() {
		return nil
	}
	members := s.committeeMembers(ctx)
	if len(members) < cfg.Quorum() || members[0].id != s.Node.ID() {
		return nil
	}
	need := 1
	initialPair := cfg.PairNetwork() && slices.Equal(cfg.ActiveAddresses(), cfg.CommitteeAddresses)
	if initialPair {
		need = 2
	} else if !cfg.PairNetwork() && cfg.CommitteeSize() == 3 {
		need = 4
	}
	targets := s.rotationTargets(members)
	if len(targets) < need {
		return nil
	}
	tip := s.Ledger.Tip()
	digest := s.Engine.CustodyDigest()
	if digest == "" {
		return errors.New("custody not ready for handover")
	}
	org := s.bindIdentity(s.committeeSigner)
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req := request{Method: "committee-candidate", ParentHash: tip, Organizer: &org}
	seen := map[string]bool{}
	var ready []ledger.Candidate
	for item := range s.committeeFanout(probe, targets, req) {
		c := item.answer.Candidate
		if item.err != nil || c == nil || c.PeerID != item.target.id || c.Custody != digest || !c.Verify(cfg, tip) {
			continue
		}
		addr := c.Address()
		if _, active := cfg.CommitteeIndex(c.PublicKey); active || seen[addr] || !s.Ledger.EligibleValidator(addr) {
			continue
		}
		seen[addr] = true
		ready = append(ready, *c)
	}
	if len(ready) < need || s.Ledger.Tip() != tip || ctx.Err() != nil {
		return ctx.Err()
	}
	// Select from a stable ordering rather than favouring response speed.
	sort.Slice(ready, func(i, j int) bool { return ready[i].Address() < ready[j].Address() })
	start := int(sha256.Sum256([]byte(tip))[0]) % len(ready)
	r := ledger.Rotation{}
	if cfg.PairNetwork() {
		room := ledger.MaxPairCommittee
		if !initialPair {
			room -= cfg.CommitteeSize()
		}
		// Retain every online seat. Only rotate a missing member when there
		// is an eligible volunteer and enough current votes for handover.
		if !initialPair && len(members) < cfg.CommitteeSize() {
			available := map[uint16]bool{}
			for _, m := range members {
				available[m.index] = true
			}
			for i, addr := range cfg.ActiveAddresses() {
				if !available[uint16(i)] && s.Ledger.ReplaceableValidator(addr) {
					r.Remove = addr
					break
				}
			}
		}
		if r.Remove == "" {
			need = min(len(ready), room)
		}
		if need == 0 {
			return nil
		}
	}
	for i := 0; i < need; i++ {
		r.Candidates = append(r.Candidates, ready[(start+i)%len(ready)])
	}
	sort.Slice(r.Candidates, func(i, j int) bool { return r.Candidates[i].Address() < r.Candidates[j].Address() })
	if !cfg.PairNetwork() && need == 1 {
		r.Remove = outgoingSeat(cfg.ActiveAddresses(), members, tip)
	}
	// Yield to rewards and wallet writes. A new parent invalidates all consents.
	if !s.coordinatorMu.TryLock() {
		return nil
	}
	defer s.coordinatorMu.Unlock()
	if s.Ledger.Tip() != tip || !s.ActiveValidator() {
		return nil
	}
	b, err := s.Ledger.MakeRotationBlock(r)
	if err != nil {
		return err
	}
	_, err = s.proposeCommittee(ctx, committeeProposal{Block: b}, members)
	return err
}

// Serialize local custody changes against a handover vote. An accepted
// rotation remains fenced across process restarts until the ledger advances.
// Ordinary transaction and reward proposals do not use this lock.
func (s *Service) beginCustodyChange() bool {
	if !s.rotation.custody.TryRLock() {
		return false
	}
	if s.Ledger.Config().Rotating() {
		v := s.committeeVoter()
		if v != nil && v.PendingRotation() {
			s.rotation.custody.RUnlock()
			return false
		}
	}
	return true
}

func (s *Service) endCustodyChange() { s.rotation.custody.RUnlock() }
