// Package chainnet synchronizes a genesis-pinned ledger over libp2p. Legacy
// networks use a single validator. Committee networks require a quorum certificate.
package chainnet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/parcel"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/wallet"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"golang.org/x/sync/singleflight"
)

const maxFrame = 8 << 20
const rpcTimeout = 20 * time.Second

type Identity struct {
	PeerID    string `json:"peer_id"`
	PublicKey []byte `json:"public_key"`
	Genesis   string `json:"genesis"`
	Signature []byte `json:"signature"`
}

func (i Identity) Address() string {
	return wallet.AddressFromPublicKey(ed25519.PublicKey(i.PublicKey))
}
func (i Identity) signingBytes() []byte {
	i.Signature = nil
	b, _ := json.Marshal(i)
	return append([]byte("IBR/v5/peer-wallet-binding\x00"), b...)
}
func GenesisID(c ledger.Config) string { return ledger.GenesisID(c) }
func (i Identity) Verify(expectedPeer, genesis string) bool {
	return i.PeerID == expectedPeer && i.Genesis == genesis && len(i.PublicKey) == 32 && len(i.Signature) == 64 && ed25519.Verify(i.PublicKey, i.signingBytes(), i.Signature)
}

type request struct {
	Recovery     *ledger.Recovery           `json:"recovery,omitempty"`
	SampleNonce  []byte                     `json:"sample_nonce,omitempty"`
	SampleSet    *sampleSet                 `json:"sample_set,omitempty"`
	Penalty      *ledger.Penalty            `json:"penalty,omitempty"`
	Reservation  *rewards.UploadReservation `json:"upload_reservation,omitempty"`
	CapacitySlot uint64                     `json:"capacity_slot,omitempty"`
	MailAddress  string                     `json:"mail_address,omitempty"`
	MailID       string                     `json:"mail_id,omitempty"`
	MailContact  *parcel.Contact            `json:"mail_contact,omitempty"`
	AfterLease   string                     `json:"after_lease,omitempty"`
	Revocation   *rewards.LeaseRevocation   `json:"lease_revocation,omitempty"`

	Ballot          uint64               `json:"ballot,omitempty"`
	Promises        []ledger.Promise     `json:"promises,omitempty"`
	Proposal        *committeeProposal   `json:"proposal,omitempty"`
	Organizer       *Identity            `json:"organizer,omitempty"`
	Certified       *ledger.Block        `json:"certified,omitempty"`
	StorageOffset   int                  `json:"storage_offset,omitempty"`
	Purge           *PurgeRequest        `json:"purge,omitempty"`
	ParcelRecall    *parcelRecallRequest `json:"parcel_recall,omitempty"`
	RepairLeaseID   string               `json:"repair_lease_id,omitempty"`
	RepairIdentity  *Identity            `json:"repair_identity,omitempty"`
	Upload          *UploadAdmission     `json:"upload,omitempty"`
	AdmissionBatch  *admissionBatch      `json:"admission_batch,omitempty"`
	WelcomeIdentity *Identity            `json:"welcome_identity,omitempty"`
	Method          string               `json:"method"`
	Height          uint64               `json:"height,omitempty"`
	ParentHash      string               `json:"parent_hash,omitempty"`
	Transaction     *ledger.Transaction  `json:"transaction,omitempty"`
	Lease           *rewards.Lease       `json:"lease,omitempty"`
}
type response struct {
	RecoveryProof *ledger.RecoveryProof  `json:"recovery_proof,omitempty"`
	Sample        *vaultSample           `json:"sample,omitempty"`
	Candidate     *ledger.Candidate      `json:"candidate,omitempty"`
	Approval      *ledger.Attestation    `json:"approval,omitempty"`
	SpreadOffers  []rewards.SpreadOffer  `json:"spread_offers,omitempty"`
	SoloPage      []capacityReport       `json:"solo_page,omitempty"`
	Capacity      *capacityReport        `json:"capacity,omitempty"`
	LeaseHeads    []rewards.LeaseHead    `json:"lease_heads,omitempty"`
	LeaseEvidence *rewards.LeaseEvidence `json:"lease_evidence,omitempty"`

	Promise         *ledger.Promise      `json:"promise,omitempty"`
	Promised        uint64               `json:"promised,omitempty"`
	Vote            *ledger.Attestation  `json:"vote,omitempty"`
	Prior           *ledger.Block        `json:"prior,omitempty"`
	MoreLocations   bool                 `json:"more_locations,omitempty"`
	Unattributed    []string             `json:"unattributed,omitempty"`
	RecallAck       []byte               `json:"recall_ack,omitempty"`
	RepairLocations []rewards.Assignment `json:"repair_locations,omitempty"`
	Contact         *parcel.Contact      `json:"contact,omitempty"`
	FreeSlots       uint64               `json:"free_slots,omitempty"`
	Error           string               `json:"error,omitempty"`
	Identity        *Identity            `json:"identity,omitempty"`
	Blocks          []ledger.Block       `json:"blocks,omitempty"`
	Accepted        string               `json:"accepted,omitempty"`
}

type Service struct {
	recovery         recoveryView
	penalties        penaltyTracker
	rotation         rotationState
	routing          peerWindow
	broadcasts       int
	solo             soloJournal
	admissionLookups singleflight.Group
	mailMu           sync.Mutex
	directoryMu      sync.Mutex
	committeeClock   func() time.Time
	leaseSyncMu      sync.Mutex
	leaseCursor      map[string]string
	committeeMu      sync.Mutex
	voter            *ledger.Voter
	committeeSigner  *wallet.Wallet
	coordinatorMu    coordinatorGate
	lanes            [3]laneBudget
	storageAuthority string
	Node             *p2p.Node
	Ledger           *ledger.Ledger
	Engine           *rewards.Engine
	LedgerPath       string
	wallet           *wallet.Wallet
	protocol         protocol.ID
	semaphore        chan struct{}
	mu               sync.Mutex
	inflight         map[peer.ID]int
	parcelIngress    map[peer.ID]bool
	shortIngress     map[peer.ID]bool
	shortReceiveMu   sync.Mutex
	syncMu           sync.Mutex
	pullMu           sync.Mutex
	parcelMu         sync.Mutex
	parcelReceiveMu  sync.Mutex
	ctx              context.Context
	cancel           context.CancelFunc
	wg               sync.WaitGroup
	closed           bool
}

func New(node *p2p.Node, w *wallet.Wallet, l *ledger.Ledger, e *rewards.Engine, ledgerPath string) (*Service, error) {
	if node == nil || w == nil || l == nil {
		return nil, errors.New("missing ledger network dependency")
	}
	s := &Service{committeeClock: time.Now, Node: node, wallet: w, Ledger: l, Engine: e, LedgerPath: ledgerPath, protocol: protocol.ID("/ibr/" + GenesisID(l.Config()) + "/ledger/3"), semaphore: make(chan struct{}, 8), inflight: map[peer.ID]int{}, parcelIngress: make(map[peer.ID]bool)}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	node.Host().SetStreamHandler(s.protocol, s.handle)
	if l.Config().IsCommittee() {
		s.initPriorityLanes()
	}
	if cfg := l.Config(); e != nil && (cfg.TestStarter != "" || cfg.HourlyPayouts()) && cfg.StorageChoice() && cfg.IsCommittee() {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			e.RunCapacityProofs(s.ctx)
		}()
	}
	if ledgerPath != "" {
		s.shortIngress = make(map[peer.ID]bool)
		node.Host().SetStreamHandler(s.parcelProtocol()+"/short", s.handleParcel)
		node.Host().SetStreamHandler(s.mailProtocol()+"/short", s.handleParcel)
		node.Host().SetStreamHandler(s.parcelProtocol(), s.handleParcel)
		node.Host().SetStreamHandler(s.mailProtocol(), s.handleParcel)
		s.wg.Add(1)
		go s.runMail()
	}
	return s, nil
}

func (s *Service) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	s.Node.Host().RemoveStreamHandler(s.protocol)
	if s.Ledger.Config().IsCommittee() {
		s.Node.Host().RemoveStreamHandler(s.laneProtocol(rewardRPC))
		s.Node.Host().RemoveStreamHandler(s.laneProtocol(paymentRPC))
	}
	s.Node.Host().RemoveStreamHandler(s.parcelProtocol() + "/short")
	s.Node.Host().RemoveStreamHandler(s.mailProtocol() + "/short")
	s.Node.Host().RemoveStreamHandler(s.parcelProtocol())
	s.Node.Host().RemoveStreamHandler(s.mailProtocol())
	s.cancel()
	s.wg.Wait()
	s.committeeMu.Lock()
	v := s.voter
	s.committeeMu.Unlock()
	if v != nil {
		_ = v.Close()
	}
}

func readFrame(r io.Reader, out any) error {
	var prefix [4]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(prefix[:])
	if n == 0 || n > maxFrame {
		return errors.New("ledger frame exceeds limit")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	if err := boundedJSON(b); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing ledger frame data")
	}
	return nil
}
func writeFrame(w io.Writer, value any) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(b) == 0 || len(b) > maxFrame {
		return errors.New("ledger frame exceeds limit")
	}
	var prefix [4]byte
	binary.BigEndian.PutUint32(prefix[:], uint32(len(b)))
	if _, err = io.Copy(w, bytes.NewReader(prefix[:])); err != nil {
		return err
	}
	_, err = io.Copy(w, bytes.NewReader(b))
	return err
}

func (s *Service) handle(stream network.Stream) {
	id := stream.Conn().RemotePeer()
	lane, budget := s.budgetFor(stream.Protocol())
	s.mu.Lock()
	// Separate inbound budgets, including while reading the request header.
	// A full document queue cannot exhaust either reserved control lane.
	if s.closed || budget.byPeer[id] >= 3 {
		s.mu.Unlock()
		_ = stream.Reset()
		return
	}
	budget.byPeer[id]++
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	stopOnClose := context.AfterFunc(s.ctx, func() { _ = stream.Reset() })
	defer stopOnClose()
	defer func() {
		s.mu.Lock()
		budget.byPeer[id]--
		if budget.byPeer[id] == 0 {
			delete(budget.byPeer, id)
		}
		s.mu.Unlock()
	}()
	select {
	case budget.active <- struct{}{}:
		defer func() { <-budget.active }()
	default:
		_ = stream.Reset()
		return
	}
	if err := stream.Scope().ReserveMemory(maxFrame, network.ReservationPriorityAlways); err != nil {
		_ = stream.Reset()
		return
	}
	defer stream.Scope().ReleaseMemory(maxFrame)
	defer stream.Close()
	_ = stream.SetDeadline(time.Now().Add(rpcTimeout))
	var req request
	if err := readFrame(stream, &req); err != nil || !allowedLane(lane, req) {
		_ = stream.Reset()
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, rpcTimeout)
	defer cancel()
	var resp response
	if isCommitteeMethod(req.Method) {
		resp = s.handleCommittee(ctx, req, id.String())
	} else if spreadMethod(req.Method) {
		resp = s.handleSpread(req, id.String())
	} else if storageDeletionMethod(req.Method) {
		resp = s.storageDeletion(ctx, req, id.String())
	} else if req.Method == "announce-contact" {
		if req.MailContact == nil || req.MailContact.PeerID != id.String() || s.cacheContact(*req.MailContact) != nil {
			resp = response{Error: "invalid wallet contact"}
		} else {
			resp = response{Accepted: "ok"}
		}
	} else if req.Method == "welcome" {
		resp = s.claimWelcome(req, id.String())
	} else if req.Method == "repair-locations" {
		resp = s.repairLocations(req, id.String())
	} else if req.Method == "authorize-upload" {
		resp = s.authorizeUpload(req, id.String())
	} else if req.Method == "authorize-upload-batch" {
		resp = s.authorizeBatch(req, id.String())
	} else {
		resp = s.dispatch(ctx, req)
	}
	if err := writeFrame(stream, resp); err != nil {
		_ = stream.Reset()
	}
}

func (s *Service) claimWelcome(req request, remote string) response {
	if s.Ledger.Config().Rotating() || !s.authorityEngine() || req.WelcomeIdentity == nil || !req.WelcomeIdentity.Verify(remote, GenesisID(s.Ledger.Config())) {
		return response{Error: "invalid welcome identity or authority"}
	}
	if err := s.Engine.ClaimWelcome(req.WelcomeIdentity.Address()); err != nil {
		return response{Error: remoteError(err)}
	}
	return response{Accepted: req.WelcomeIdentity.Address()}
}
func (s *Service) dispatch(ctx context.Context, req request) response {
	switch req.Method {
	case "lookup-contact":
		c, err := s.cachedContact(req.MailAddress)
		if err != nil {
			return response{Error: "unknown wallet contact"}
		}
		return response{Contact: &c}
	case "mail-capacity":
		if s.LedgerPath == "" {
			return response{}
		}
		return response{FreeSlots: s.Node.FreeStorageSlots()}
	case "mail-receipt":
		return s.mailReceipt(req.MailID)
	case "mail-recall":
		return s.mailRecall(req.ParcelRecall)
	case "recall-parcel":
		return s.acceptRecall(req.ParcelRecall)
	case "contact":
		c, e := s.Contact()
		if e != nil {
			return response{Error: "contact unavailable"}
		}
		return response{Contact: &c}
	case "capacity":
		return response{FreeSlots: s.Node.FreeStorageSlots()}
	case "identity":
		i := Identity{PeerID: s.Node.ID(), PublicKey: s.wallet.PublicKey(), Genesis: GenesisID(s.Ledger.Config())}
		i.Signature = s.wallet.Sign(i.signingBytes())
		return response{Identity: &i}
	case "blocks", "block-page":
		if req.Height > s.Ledger.Height() {
			return response{Error: "requested height is ahead of this node"}
		}
		if req.ParentHash != "" {
			parent := GenesisID(s.Ledger.Config())
			if req.Height > 0 {
				if block, ok := s.Ledger.BlockAt(req.Height); ok {
					parent = block.Hash()
				}
			}
			if parent != req.ParentHash {
				return response{Error: "requested history diverges at the synchronization point"}
			}
		}
		if req.Method == "block-page" && s.Ledger.Config().IsCommittee() {
			return s.committeePage(req.Height)
		}
		if b, ok := s.Ledger.BlockAt(req.Height + 1); ok {
			return response{Blocks: []ledger.Block{b}}
		}
		return response{}
	case "submit":
		if s.Ledger.Config().Rotating() || !s.authorityEngine() {
			return response{Error: "this peer is not the configured devnet validator"}
		}
		if req.Transaction == nil {
			return response{Error: "transaction required"}
		}
		if err := s.Engine.Submit(*req.Transaction); err != nil {
			return response{Error: remoteError(err)}
		}
		return response{Accepted: req.Transaction.ID()}
	case "upload-ready":
		if !s.authorityEngine() || !canonicalID(req.RepairLeaseID) || !s.Engine.UploadReady(req.RepairLeaseID) {
			return response{Error: "upload proofs pending"}
		}
		return response{Accepted: req.RepairLeaseID}
	case "register", "revise", "reserve-upload":
		if !s.authorityEngine() {
			return response{Error: "this peer is not the configured devnet validator"}
		}
		if req.Lease == nil || (req.Method == "register" && req.Transaction == nil) || (req.Method == "reserve-upload" && (req.Reservation == nil || !s.UploadReservationsEnabled())) {
			return response{Error: "signed lease and payment required"}
		}
		if err := req.Lease.Verify(s.Ledger.Config()); err != nil {
			return response{Error: remoteError(err)}
		}
		if req.Method == "register" {
			if err := req.Transaction.Verify(s.Ledger.Config()); err != nil {
				return response{Error: remoteError(err)}
			}
			if req.Transaction.Sender() != req.Lease.Owner() || req.Transaction.Amount > s.Ledger.Balance(req.Lease.Owner()) {
				return response{Error: "invalid or unfunded lease payment"}
			}
		}
		bindings := map[string]string{}
		for _, a := range req.Lease.Assignments {
			if bound, ok := bindings[a.PeerID]; ok {
				if bound != a.Address {
					return response{Error: "conflicting payout identity"}
				}
				continue
			}
			if err := s.Node.Remember([]p2p.Replica{{PeerID: a.PeerID, Addresses: a.Addresses}}); err != nil {
				return response{Error: "invalid holder address"}
			}
			if s.Ledger.Config().IsCommittee() && s.Engine.RecordedBinding(req.Lease.ID, a.PeerID, a.Address) {
				bindings[a.PeerID] = a.Address
				continue
			}
			binding, err := s.GetIdentity(ctx, a.PeerID)
			if err != nil || binding.Address() != a.Address {
				return response{Error: "holder wallet binding could not be verified"}
			}
			bindings[a.PeerID] = a.Address
		}
		if !s.beginCustodyChange() {
			return response{Error: "custody handover pending"}
		}
		defer s.endCustodyChange()
		if !s.authorityEngine() {
			return response{Error: "validator no longer active"}
		}
		if req.Method == "reserve-upload" {
			if err := s.Engine.ReserveUpload(*req.Lease, *req.Reservation); err != nil {
				return response{Error: remoteError(err)}
			}
			return response{Accepted: req.Lease.ID}
		}
		if req.Method == "revise" {
			if err := s.Engine.Revise(*req.Lease); err != nil {
				return response{Error: remoteError(err)}
			}
			return response{Accepted: req.Lease.ID}
		}
		if err := s.Engine.Register(*req.Lease, *req.Transaction); err != nil {
			return response{Error: remoteError(err)}
		}
		return response{Accepted: req.Transaction.ID()}
	default:
		return response{Error: "unknown ledger method"}
	}
}

func (s *Service) call(ctx context.Context, remote string, req request) (response, error) {
	if err := s.ctx.Err(); err != nil {
		return response{}, err
	}
	if remote == s.Node.ID() {
		var r response
		if isCommitteeMethod(req.Method) {
			r = s.handleCommittee(ctx, req, s.Node.ID())
		} else if spreadMethod(req.Method) {
			r = s.handleSpread(req, s.Node.ID())
		} else if storageDeletionMethod(req.Method) {
			r = s.storageDeletion(ctx, req, s.Node.ID())
		} else if req.Method == "welcome" {
			r = s.claimWelcome(req, s.Node.ID())
		} else if req.Method == "repair-locations" {
			r = s.repairLocations(req, s.Node.ID())
		} else if req.Method == "authorize-upload" {
			r = s.authorizeUpload(req, s.Node.ID())
		} else if req.Method == "authorize-upload-batch" {
			r = s.authorizeBatch(req, s.Node.ID())
		} else {
			r = s.dispatch(ctx, req)
		}
		if r.Error != "" {
			return r, errors.New(r.Error)
		}
		return r, nil
	}
	id, err := peer.Decode(remote)
	if err != nil {
		return response{}, err
	}
	if err = s.Node.ResolvePeer(ctx, remote); err != nil {
		return response{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	stream, err := s.Node.OpenStream(ctx, id, s.protocolsFor(ctx, req)...)
	if err != nil {
		return response{}, err
	}
	defer stream.Close()
	if err = stream.Scope().ReserveMemory(maxFrame, network.ReservationPriorityAlways); err != nil {
		_ = stream.Reset()
		return response{}, err
	}
	defer stream.Scope().ReleaseMemory(maxFrame)
	if d, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(d)
	}
	stop := context.AfterFunc(ctx, func() { _ = stream.Reset() })
	defer stop()
	stopService := context.AfterFunc(s.ctx, func() { _ = stream.Reset() })
	defer stopService()
	if err = writeFrame(stream, req); err != nil {
		_ = stream.Reset()
		return response{}, err
	}
	var r response
	if err = readFrame(stream, &r); err != nil {
		_ = stream.Reset()
		return response{}, err
	}
	if r.Error != "" {
		return r, errors.New(r.Error)
	}
	return r, nil
}

// RequestWelcome submits a signed wallet binding and waits for the grant to
// appear on the local ledger, including when the original request was retried.
func (s *Service) RequestWelcome(ctx context.Context, authority string) error {
	if s.Ledger.WelcomeClaimed(s.wallet.Address()) {
		return nil
	}
	if s.Ledger.Config().IsCommittee() {
		i := s.localIdentity()
		_, err := s.submitCommittee(ctx, request{Method: "committee-submit", WelcomeIdentity: &i})
		return err
	}
	if err := s.verifyAuthority(ctx, authority); err != nil {
		return err
	}
	i := Identity{PeerID: s.Node.ID(), PublicKey: s.wallet.PublicKey(), Genesis: GenesisID(s.Ledger.Config())}
	i.Signature = s.wallet.Sign(i.signingBytes())
	r, err := s.call(ctx, authority, request{Method: "welcome", WelcomeIdentity: &i})
	if err != nil {
		return err
	}
	if r.Accepted != s.wallet.Address() {
		return errors.New("invalid welcome acknowledgement")
	}
	if _, err := s.Sync(ctx, authority); err != nil {
		return err
	}
	if !s.Ledger.WelcomeClaimed(s.wallet.Address()) {
		return errors.New("welcome grant has not been confirmed")
	}
	return nil
}
func (s *Service) GetIdentity(ctx context.Context, remote string) (Identity, error) {
	r, err := s.call(ctx, remote, request{Method: "identity"})
	if err != nil {
		return Identity{}, err
	}
	if r.Identity == nil || !r.Identity.Verify(remote, GenesisID(s.Ledger.Config())) {
		return Identity{}, errors.New("invalid peer/wallet binding or different genesis")
	}
	return *r.Identity, nil
}
func (s *Service) Submit(ctx context.Context, authority string, tx ledger.Transaction) (string, error) {
	if s.Ledger.Config().IsCommittee() {
		return s.submitCommittee(ctx, request{Method: "committee-submit", Transaction: &tx})
	}
	if err := s.verifyAuthority(ctx, authority); err != nil {
		return "", err
	}
	r, e := s.call(ctx, authority, request{Method: "submit", Transaction: &tx})
	if e == nil && r.Accepted != tx.ID() {
		return "", errors.New("invalid transaction acknowledgement")
	}
	return r.Accepted, e
}
func (s *Service) Register(ctx context.Context, authority string, l rewards.Lease, tx ledger.Transaction) (string, error) {
	if s.Ledger.Config().IsCommittee() {
		if err := s.storageQuorum(ctx, request{Method: "register", Transaction: &tx, Lease: &l}, tx.ID()); err != nil {
			return "", err
		}
		return tx.ID(), nil
	}
	if err := s.verifyAuthority(ctx, authority); err != nil {
		return "", err
	}
	r, e := s.call(ctx, authority, request{Method: "register", Transaction: &tx, Lease: &l})
	if e == nil && r.Accepted != tx.ID() {
		return "", errors.New("invalid lease acknowledgement")
	}
	return r.Accepted, e
}

func (s *Service) Revise(ctx context.Context, authority string, l rewards.Lease) error {
	if s.Ledger.Config().IsCommittee() {
		return s.storageQuorum(ctx, request{Method: "revise", Lease: &l}, l.ID)
	}
	if err := s.verifyAuthority(ctx, authority); err != nil {
		return err
	}
	r, err := s.call(ctx, authority, request{Method: "revise", Lease: &l})
	if err != nil {
		return err
	}
	if r.Accepted != l.ID {
		return errors.New("invalid revision acknowledgement")
	}
	return nil
}

// Sync imports blocks after validating the parent, state transition, and
// signature or committee certificate required by the local genesis.
func (s *Service) Sync(ctx context.Context, authority string) (int, error) {
	if s.Ledger.Config().IsCommittee() {
		return s.syncCommittee(ctx)
	}
	if authority == s.Node.ID() {
		return 0, nil
	}
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	if err := s.verifyAuthority(ctx, authority); err != nil {
		return 0, err
	}
	return s.syncBlocks(ctx, authority, 4096)
}

// Single-authority callers hold syncMu. Committee pulls hold pullMu and use
// applyCertificate to serialize each commit. The source of the bytes never changes
// which genesis, parent, signing key or state transitions the ledger accepts.
func (s *Service) syncBlocks(ctx context.Context, source string, limit int) (int, error) {
	count := 0
	for ; count < limit; count++ {
		head := s.Ledger.Totals()
		r, err := s.call(ctx, source, request{Method: "blocks", Height: head.Height, ParentHash: head.Tip})
		if err != nil {
			return count, err
		}
		if len(r.Blocks) == 0 {
			return count, nil
		}
		if len(r.Blocks) != 1 {
			return count, errors.New("unexpected block batch size")
		}
		if s.Ledger.Config().IsCommittee() {
			if r.Blocks[0].Height != head.Height+1 {
				return count, errors.New("unexpected block height")
			}
			err = s.applyCertificate(r.Blocks[0])
		} else if s.LedgerPath != "" {
			err = s.Ledger.ApplyBlockAndSave(r.Blocks[0], time.Now(), s.LedgerPath)
		} else {
			err = s.Ledger.ApplyBlock(r.Blocks[0], time.Now())
		}
		if err != nil {
			return count, err
		}
	}
	return count, errors.New("sync batch limit reached; resume on next poll")
}

func (s *Service) verifyAuthority(ctx context.Context, authority string) error {
	i, err := s.GetIdentity(ctx, authority)
	if err != nil {
		return err
	}
	if !bytes.Equal(i.PublicKey, s.Ledger.Config().ValidatorPublicKey) {
		return errors.New("peer is not the pinned devnet validator")
	}
	return nil
}

// Consensus validation errors are safe to report, but operating-system errors
// can include a host username or data directory. Never serialize those paths.
func remoteError(err error) string {
	var pathError *os.PathError
	var linkError *os.LinkError
	if errors.As(err, &pathError) || errors.As(err, &linkError) {
		return "node_storage_failure: the operator must check local persistence"
	}
	return err.Error()
}
