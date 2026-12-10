// Committee blocks are finalized before a payment is acknowledged. A node
// disconnected from a quorum can read its old tip but cannot issue credit.
package chainnet

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/wallet"
	"github.com/libp2p/go-libp2p/core/peer"
)

type committeeProposal struct {
	Capacity []capacityReport `json:"capacity,omitempty"`
	Storage  bool             `json:"storage,omitempty"`
	Block    ledger.Block     `json:"block"`
	Claim    *Identity        `json:"claim,omitempty"`
}

func (s *Service) EnableCommittee(v *ledger.Voter, w *wallet.Wallet) error {
	if v == nil || w == nil {
		return errors.New("validator signing identity unavailable")
	}
	cfg := s.Ledger.Config()
	if _, ok := cfg.CommitteeIndex(w.PublicKey()); !ok && (!cfg.Rotating() || w.Address() != s.wallet.Address()) {
		return errors.New("wallet is outside the genesis committee")
	}
	s.committeeMu.Lock()
	defer s.committeeMu.Unlock()
	if s.voter != nil {
		return errors.New("validator already enabled")
	}
	s.voter = v
	s.committeeSigner = w
	return nil
}

func (s *Service) committeeVoter() *ledger.Voter {
	s.committeeMu.Lock()
	defer s.committeeMu.Unlock()
	if s.voter != nil {
		// The signer object remains open while a wallet is in standby. Authority
		// comes only from the certified membership at the current parent.
		if _, ok := s.Ledger.Config().CommitteeIndex(s.committeeSigner.PublicKey()); !ok {
			return nil
		}
	}
	return s.voter
}

func (s *Service) ActiveValidator() bool { return s.committeeVoter() != nil }

// A standby engine may import confirmed custody data before handover. It
// cannot authorize storage, submit votes, or acknowledge writes for others.
func (s *Service) authorityEngine() bool {
	return s.Engine != nil && (!s.Ledger.Config().Rotating() || s.ActiveValidator())
}

func isCommitteeMethod(method string) bool {
	if method == "committee-outage-ready" || method == "committee-outage-sign" {
		return true
	}
	switch method {
	case "committee-evidence", "committee-candidate", "committee-sample", "committee-capacity", "committee-storage-heads", "committee-storage-lease", "committee-member", "committee-submit", "committee-prepare", "committee-accept", "committee-commit":
		return true
	}
	return false
}

func (s *Service) localIdentity() Identity { return s.bindIdentity(s.wallet) }

func (s *Service) bindIdentity(w *wallet.Wallet) Identity {
	i := Identity{PeerID: s.Node.ID(), PublicKey: w.PublicKey(), Genesis: GenesisID(s.Ledger.Config())}
	i.Signature = w.Sign(i.signingBytes())
	return i
}

func (s *Service) applyCertificate(b ledger.Block) error {
	if b.Rotation != nil || b.Recovery != nil {
		s.rotation.custody.Lock()
		defer s.rotation.custody.Unlock()
	}
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	if old, ok := s.Ledger.BlockAt(b.Height); ok {
		if old.Hash() != b.Hash() {
			s.observeConflict(b)
			return errors.New("certificate conflicts with local history")
		}
		return nil
	}
	if s.LedgerPath != "" {
		return s.Ledger.ApplyBlockAndSave(b, time.Now(), s.LedgerPath)
	}
	return s.Ledger.ApplyBlock(b, time.Now())
}

func (s *Service) handleCommittee(ctx context.Context, r request, remote string) response {
	cfg := s.Ledger.Config()
	if !cfg.IsCommittee() {
		return response{Error: "committee unavailable"}
	}
	if r.Method == "committee-sample" {
		return s.answerSample(r, remote)
	}
	if r.Method == "committee-outage-ready" || r.Method == "committee-outage-sign" {
		return s.answerRecovery(r, remote)
	}
	if r.Method == "committee-evidence" {
		return s.receivePenalty(r.Penalty)
	}
	if r.Method == "committee-candidate" {
		return s.answerCandidacy(r, remote)
	}
	if r.Method == "committee-commit" {
		if r.Certified == nil {
			return response{Error: "missing block"}
		}
		if err := s.applyCertificate(*r.Certified); err != nil {
			return response{Error: remoteError(err)}
		}
		return response{Accepted: r.Certified.Hash()}
	}
	voter := s.committeeVoter()
	if voter == nil {
		return response{Error: "peer is not voting"}
	}
	switch r.Method {
	case "committee-capacity":
		return s.reportCapacity(r, remote)
	case "committee-storage-heads", "committee-storage-lease":
		if s.Engine == nil || r.Organizer == nil || !r.Organizer.Verify(remote, GenesisID(cfg)) {
			return response{Error: "storage replication requires an authenticated committee member"}
		}
		if _, ok := cfg.CommitteeIndex(r.Organizer.PublicKey); !ok {
			if !cfg.Rotating() || !s.Ledger.EligibleValidator(r.Organizer.Address()) {
				return response{Error: "storage replication requires a current validator or an eligible standby"}
			}
			s.rotation.remember(remote)
		}
		if r.Method == "committee-storage-heads" {
			return response{LeaseHeads: s.Engine.LeaseHeads(r.AfterLease)}
		}
		ev, ok := s.Engine.LeaseEvidence(r.RepairLeaseID)
		if !ok {
			return response{Error: "unknown lease evidence"}
		}
		return response{LeaseEvidence: &ev}
	case "committee-member":
		i := s.bindIdentity(s.committeeSigner)
		out := response{Identity: &i}
		// The requester's seat must be authenticated before disclosing any
		// pending rewards. Ordinary discovery still exchanges only identities.
		if r.Organizer != nil && r.Organizer.Verify(remote, GenesisID(cfg)) && s.SharedCapacityEnabled() {
			if _, ok := cfg.CommitteeIndex(r.Organizer.PublicKey); ok {
				out.SoloPage = s.soloReports(soloBatch)
			}
		}
		return out
	case "committee-submit":
		if r.WelcomeIdentity != nil && !r.WelcomeIdentity.Verify(remote, GenesisID(cfg)) {
			return response{Error: "invalid wallet activation binding"}
		}
		b, err := s.coordinate(ctx, r)
		if err != nil {
			return response{Error: remoteError(err)}
		}
		return response{Blocks: []ledger.Block{b}}
	}
	if r.Organizer == nil || !r.Organizer.Verify(remote, GenesisID(cfg)) {
		return response{Error: "missing authenticated organizer"}
	}
	index, ok := cfg.CommitteeIndex(r.Organizer.PublicKey)
	if !ok || cfg.BallotMember(r.Ballot) != index || r.Ballot == 0 {
		return response{Error: "ballot outside authenticated organizer identity"}
	}
	switch r.Method {
	case "committee-prepare":
		var approval *ledger.Attestation
		if cfg.Rotating() {
			// Approval signs only the value whose evidence this member checked.
			// Carry it with the promise so normal settlement needs no extra round.
			if r.Proposal == nil || r.Proposal.Block.Height != r.Height || r.Proposal.Block.PreviousHash != r.ParentHash {
				return response{Error: "prepare requires a matching proposal"}
			}
			b := r.Proposal.Block
			if err := s.Ledger.ValidateProposal(b, time.Now()); err != nil {
				return response{Error: remoteError(err)}
			}
			if err := s.verifyCommitteeProposal(ctx, *r.Proposal); err != nil {
				return response{Error: remoteError(err)}
			}
			a, err := cfg.SignApproval(b, s.committeeSigner)
			if err != nil {
				return response{Error: remoteError(err)}
			}
			approval = &a
		}
		promise, prior, err := voter.Prepare(r.Height, r.ParentHash, r.Ballot)
		if err != nil {
			return response{Error: remoteError(err), Promised: voter.Promised()}
		}
		return response{Promise: &promise, Prior: prior, Approval: approval}
	case "committee-accept":
		if r.Proposal == nil {
			return response{Error: "missing proposal"}
		}
		b := r.Proposal.Block
		if b.Rotation != nil {
			s.rotation.custody.Lock()
			defer s.rotation.custody.Unlock()
		}
		required, err := s.Ledger.CheckCommitteePromises(b.Height, b.PreviousHash, r.Ballot, r.Promises)
		if err != nil {
			return response{Error: remoteError(err)}
		}
		// Rotating committees also require a durable quorum of independent
		// evidence approvals. A single claimed prior acceptance is insufficient.
		if cfg.Rotating() && !cfg.CheckApprovals(b) {
			return response{Error: "missing independent proposal approvals"}
		}
		if required == "" {
			if err = s.verifyCommitteeProposal(ctx, *r.Proposal); err != nil {
				return response{Error: remoteError(err)}
			}
		} else if required != b.Hash() {
			return response{Error: "previously accepted value must be preserved"}
		}
		a, err := voter.Accept(b, time.Now(), r.Ballot, r.Promises)
		if err != nil {
			return response{Error: remoteError(err), Promised: voter.Promised()}
		}
		return response{Vote: &a}
	}
	return response{Error: "invalid committee request"}
}

func (s *Service) verifyCommitteeProposal(ctx context.Context, p committeeProposal) error {
	if p.Block.Launch != nil {
		if p.Storage || p.Claim != nil || len(p.Capacity) > 0 {
			return errors.New("unexpected evidence on a launch block")
		}
		// Every challenge and timestamp is in the signed proposal.
		return s.Ledger.ValidateProposal(p.Block, time.Now())
	}
	if p.Block.Penalty != nil || p.Block.Rotation != nil {
		if p.Storage || p.Claim != nil || len(p.Capacity) > 0 {
			return errors.New("unexpected evidence on a membership block")
		}
		if p.Block.Penalty != nil {
			return s.Ledger.ValidateProposal(p.Block, time.Now())
		}
		if err := s.Ledger.ValidateProposal(p.Block, time.Now()); err != nil {
			return err
		}
		return s.checkHandover(p.Block)
	}
	if len(p.Capacity) > 0 && p.Capacity[0].Solo {
		return s.verifySoloProposal(p)
	}
	// A payment may reuse the most recent certified slot; never move
	// past pending evidence while it is being reconciled.
	if p.Block.WelcomeAddress == "" && s.SharedCapacityEnabled() {
		if own := s.soloReport(); own != nil && p.Block.Slot >= own.Slot {
			return errors.New("earlier solo rewards await reconciliation")
		}
	}
	if p.Storage {
		if p.Claim != nil {
			return errors.New("unexpected claim in storage proof")
		}
		return s.verifyCommitteeStorage(ctx, p.Block, p.Capacity)
	}
	if len(p.Capacity) != 0 {
		return errors.New("unexpected capacity evidence")
	}
	if err := validateCommitteeIntent(s.Ledger.Config(), p.Block, p.Claim); err != nil {
		return err
	}
	if s.Engine != nil && len(p.Block.Transactions) == 1 && s.UploadReservationsEnabled() && !s.Engine.AllowsUserPayment(p.Block.Transactions[0]) {
		return errors.New("transaction exceeds funds available after upload reservations")
	}
	return nil
}

func validateCommitteeIntent(cfg ledger.Config, b ledger.Block, claim *Identity) error {
	if len(b.Certificate) != 0 || len(b.VerifiedHosts) != 0 || len(b.Signature) != 0 {
		return errors.New("unexpected certificate or unverified storage claims")
	}
	if b.WelcomeAddress != "" {
		if claim == nil || !claim.Verify(claim.PeerID, GenesisID(cfg)) || claim.Address() != b.WelcomeAddress || len(b.Transactions) != 0 {
			return errors.New("invalid welcome evidence")
		}
		return nil
	}
	if len(b.Transactions) != 1 || claim != nil {
		return errors.New("expected one signed transaction")
	}
	switch b.Transactions[0].Kind {
	case ledger.Transfer, ledger.PrivateDelivery, ledger.PriceVote:
		return b.Transactions[0].Verify(cfg)
	}
	return errors.New("storage settlement needs replicated proof evidence")
}

type member struct {
	solo  []capacityReport
	index uint16
	id    string
}

// Rotate a bounded page of live links and prefer previously authenticated voters.
func (s *Service) connectedCandidates() []member {
	net := s.Node.Host().Network()
	limit := 12
	cfg := s.Ledger.Config()
	if cfg.PairNetwork() {
		limit = cfg.CommitteeSize() + 12
	}
	return s.routing.sample(net.Peers(), limit, cfg.CommitteeSize(), func(id peer.ID) bool { return len(net.ConnsToPeer(id)) != 0 })
}

func (s *Service) committeeMembers(ctx context.Context) []member {
	return s.committeeRoster(ctx, false)
}

func (s *Service) committeeRoster(ctx context.Context, rewards bool) []member {
	return s.probeRoster(ctx, rewards, s.connectedCandidates())
}

func (s *Service) probeRoster(ctx context.Context, rewards bool, candidates []member) []member {
	cfg := s.Ledger.Config()
	roster := map[uint16]member{}
	req := request{Method: "committee-member"}
	if s.committeeVoter() != nil {
		i, ok := cfg.CommitteeIndex(s.committeeSigner.PublicKey())
		if ok {
			m := member{index: i, id: s.Node.ID()}
			if rewards && s.UploadReservationsEnabled() {
				org := s.bindIdentity(s.committeeSigner)
				req.Organizer = &org
				if s.SharedCapacityEnabled() {
					m.solo = s.soloReports(soloBatch)
				}
			}
			roster[i] = m
		}
	}
	// This probe queries only already-connected streams. Leave time for a
	// healthy quorum to act when a sleeping observer does not answer.
	probe, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	var grace *time.Timer
	defer func() {
		if grace != nil {
			grace.Stop()
		}
	}()
	for item := range s.committeeFanout(probe, candidates, req) {
		id := item.target.id
		r := item.answer
		if item.err != nil || r.Identity == nil || !r.Identity.Verify(id, GenesisID(cfg)) {
			continue
		}
		if i, ok := cfg.CommitteeIndex(r.Identity.PublicKey); ok {
			s.routing.remember(i, id)
			m := member{index: i, id: id}
			if req.Organizer != nil && len(r.SoloPage) <= soloBatch {
				m.solo = r.SoloPage
			}
			roster[i] = m
		}
		if len(roster) == cfg.CommitteeSize() {
			break
		}
		if grace == nil && cfg.IsCommittee() && len(roster) >= cfg.Quorum() {
			// Keep room for a third capacity contributor while bounding the
			// effect of a silent connection after the threshold is met.
			delay := 350 * time.Millisecond
			if rewards {
				delay = rewardGrace(cfg, s.committeeClock())
			}
			grace = time.AfterFunc(delay, stop)
		}
	}
	out := make([]member, 0, len(roster))
	for _, m := range roster {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].index < out[j].index })
	return out
}

func (s *Service) submitCommittee(ctx context.Context, req request) (string, error) {
	ctx = WithWalletPriority(ctx)
	members := s.committeeMembers(ctx)
	if len(members) == 0 {
		return "", errors.New("no connected active validator")
	}
	var last error
	for _, m := range members {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		r, err := s.call(ctx, m.id, req)
		if err != nil {
			last = err
			continue
		}
		if len(r.Blocks) != 1 {
			return "", errors.New("missing finalized block")
		}
		b := r.Blocks[0]
		if err = s.applyCertificate(b); err != nil {
			// A resumed wallet may be behind the committing member by several blocks.
			if _, err = s.syncCommittee(ctx); err != nil {
				return "", err
			}
			if err = s.applyCertificate(b); err != nil {
				return "", err
			}
		}
		if req.Transaction != nil && len(b.Transactions) == 1 && b.Transactions[0].ID() == req.Transaction.ID() {
			return req.Transaction.ID(), nil
		}
		if req.WelcomeIdentity != nil && b.WelcomeAddress == req.WelcomeIdentity.Address() {
			return b.WelcomeAddress, nil
		}
		return "", errors.New("certificate did not settle requested operation")
	}
	return "", last
}

func (s *Service) coordinate(ctx context.Context, r request) (ledger.Block, error) {
	ctx = WithWalletPriority(ctx)
	var zero ledger.Block
	cfg := s.Ledger.Config()
	if (r.Transaction == nil) == (r.WelcomeIdentity == nil) {
		return zero, errors.New("submit one activation or transaction")
	}
	// Catch up from any authenticated replica. Consensus validation is local.
	_, _ = s.syncCommittee(ctx)
	if cfg.TestStarter != "" && s.Ledger.Height() == 0 {
		return zero, errors.New("waiting for the first test wallet to establish its online connection")
	}
	if b, ok := s.settled(r); ok {
		return b, nil
	}
	members := s.committeeRoster(ctx, r.Transaction != nil)
	if len(members) < cfg.Quorum() {
		return zero, errors.New("waiting for a connected validator quorum")
	}
	// Network catch-up and roster queries must never hold the proposer
	// gate. Recheck idempotence after another ballot may have completed.
	if err := s.coordinatorMu.acquire(ctx, false); err != nil {
		return zero, err
	}
	defer s.coordinatorMu.Unlock()
	if b, ok := s.settled(r); ok {
		return b, nil
	}
	for attempt := 0; attempt < 3; attempt++ {
		var b ledger.Block
		var err error
		if r.WelcomeIdentity != nil {
			b, err = s.Ledger.MakeWelcomeBlock(s.Ledger.NextWelcomeSlot(), r.WelcomeIdentity.Address())
		} else {
			completed := (s.committeeClock().Unix()-cfg.GenesisTime)/cfg.SlotSeconds() - 1
			if completed < 0 {
				return zero, errors.New("first settlement slot has not closed")
			}
			slot := uint64(completed)
			if s.hasUnsettledSolo(members, slot) {
				// A payment-only block can extend the chain at the previous
				// slot without closing an intervening reward interval.
				if r.Transaction.Kind == ledger.PriceVote {
					return zero, errors.New("retry vote after pending solo rewards settle")
				}
				slot, _, _ = s.Ledger.RewardStatus()
			} else if s.SharedCapacityEnabled() && r.Transaction.Kind != ledger.PriceVote {
				// Ordinary payments need not advance the reward clock, even if
				// a proof ballot spanning the slot boundary is still in flight.
				if last, have, _ := s.Ledger.RewardStatus(); have && last < slot {
					slot = last
				}
			}
			b, err = s.Ledger.MakeBlock(slot, []ledger.Transaction{*r.Transaction}, nil)
		}
		if err != nil {
			return zero, err
		}
		final, err := s.proposeCommittee(ctx, committeeProposal{Block: b, Claim: r.WelcomeIdentity}, members)
		if err != nil {
			return zero, err
		}
		if final.Hash() == b.Hash() {
			return final, nil
		}
		if result, ok := s.settled(r); ok {
			return result, nil
		}

	}
	return zero, errors.New("settled previously accepted history; retry request")
}

func (s *Service) proposeCommittee(ctx context.Context, proposal committeeProposal, members []member) (ledger.Block, error) {
	var zero ledger.Block
	cfg := s.Ledger.Config()
	b := proposal.Block
	if err := s.verifyCommitteeProposal(ctx, proposal); err != nil {
		return zero, err
	}
	if err := s.Ledger.ValidateProposal(b, time.Now()); err != nil {
		return zero, err
	}
	org := s.bindIdentity(s.committeeSigner)
	v := s.committeeVoter()
	if v == nil {
		return zero, errors.New("validator no longer active")
	}
	floor := v.Promised()
	needStarter := s.Ledger.StarterOpen()
	var haveStarter bool
	var ballot uint64
	var approvals []ledger.Attestation
	var promises []ledger.Promise
	var prior map[string]ledger.Block
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		ballot, err = v.NextBallot(floor)
		if err != nil {
			return zero, err
		}
		phase, stop := context.WithCancel(ctx)
		prepare := request{Method: "committee-prepare", Ballot: ballot, Height: b.Height, ParentHash: b.PreviousHash, Organizer: &org}
		if cfg.Rotating() {
			copyProposal := proposal
			prepare.Proposal = &copyProposal
		}
		replies := s.committeeFanout(phase, members, prepare)
		approvals = nil
		haveStarter = !needStarter
		promises = nil
		prior = map[string]ledger.Block{}
		for item := range replies {
			r := item.answer
			if item.err != nil {
				if r.Promised > floor {
					floor = r.Promised
				}
				continue
			}
			p := r.Promise
			if p == nil || p.Member != item.target.index || p.Height != b.Height || p.Parent != b.PreviousHash || p.Ballot != ballot || !cfg.VerifyPromise(*p) {
				continue
			}
			if cfg.Rotating() && (r.Approval == nil || r.Approval.Member != item.target.index || !cfg.VerifyApproval(b, *r.Approval)) {
				continue
			}
			if p.AcceptedHash != "" {
				if r.Prior == nil || r.Prior.Hash() != p.AcceptedHash || cfg.Rotating() && !cfg.CheckApprovals(*r.Prior) {
					continue
				}
				prior[p.AcceptedHash] = *r.Prior
			}
			haveStarter = haveStarter || wallet.AddressFromPublicKey(p.PublicKey) == cfg.TestStarter
			if cfg.Rotating() {
				approvals = append(approvals, *r.Approval)
			}
			promises = append(promises, *p)
			if haveStarter && len(promises) >= cfg.Quorum() {
				break
			}
		}
		stop()
		if haveStarter && len(promises) >= cfg.Quorum() {
			break
		}
		if ctx.Err() != nil {
			return zero, ctx.Err()
		}
		if floor <= ballot {
			return zero, errors.New("insufficient committee promises")
		}
	}
	required, err := s.Ledger.CheckCommitteePromises(b.Height, b.PreviousHash, ballot, promises)
	if err != nil {
		return zero, err
	}
	if required != "" {
		var ok bool
		b, ok = prior[required]
		if !ok {
			return zero, errors.New("missing accepted proposal for recovery")
		}
		proposal.Block = b
	} else if cfg.Rotating() {
		b.Approvals = approvals
		proposal.Block = b
	}
	if cfg.Rotating() && !cfg.CheckApprovals(b) {
		return zero, errors.New("committee evidence approvals unavailable")
	}
	phase, stop := context.WithCancel(ctx)
	replies := s.committeeFanout(phase, members, request{Method: "committee-accept", Organizer: &org, Proposal: &proposal, Ballot: ballot, Promises: promises})
	haveStarter = !needStarter
	for item := range replies {
		vote := item.answer.Vote
		if item.err != nil || vote == nil || vote.Member != item.target.index || !cfg.VerifyAttestation(proposal.Block, *vote) {
			continue
		}
		haveStarter = haveStarter || wallet.AddressFromPublicKey(vote.PublicKey) == cfg.TestStarter
		b.Certificate = append(b.Certificate, *vote)
		if haveStarter && len(b.Certificate) >= cfg.Quorum() {
			break
		}
	}
	stop()
	if !haveStarter || len(b.Certificate) < cfg.Quorum() {
		return zero, errors.New("insufficient matching votes; operation not finalized")
	}
	if err = s.applyCertificate(b); err != nil {
		return zero, err
	}
	// Send finalized history to observers as well as voters. Missed commits
	// are imported on the next periodic synchronization.
	s.announceCertificate(ctx, b)
	return b, nil
}

func (s *Service) settled(r request) (ledger.Block, bool) {
	if r.Transaction != nil {
		if _, ok := s.Ledger.ConfirmedTransaction(r.Transaction.ID()); !ok {
			return ledger.Block{}, false
		}
	}
	if r.WelcomeIdentity != nil && !s.Ledger.WelcomeClaimed(r.WelcomeIdentity.Address()) {
		return ledger.Block{}, false
	}
	for h := s.Ledger.Height(); h > 0; h-- {
		b, ok := s.Ledger.BlockAt(h)
		if !ok {
			break
		}
		if r.WelcomeIdentity != nil && b.WelcomeAddress == r.WelcomeIdentity.Address() {
			return b, true
		}
		if r.Transaction != nil && len(b.Transactions) == 1 && b.Transactions[0].ID() == r.Transaction.ID() {
			return b, true
		}
	}
	return ledger.Block{}, false
}

type memberReply struct {
	target member
	answer response
	err    error
}

// A delayed member cannot hold up a healthy majority. All callers either drain
// or cancel; the buffered channel also allows late responses to return safely.
func (s *Service) committeeFanout(ctx context.Context, members []member, r request) <-chan memberReply {
	ch := make(chan memberReply, len(members))
	var wg sync.WaitGroup
	for _, m := range members {
		wg.Add(1)
		go func(m member) {
			defer wg.Done()
			answer, err := s.call(ctx, m.id, r)
			ch <- memberReply{m, answer, err}
		}(m)
	}
	go func() { wg.Wait(); close(ch) }()
	return ch
}
