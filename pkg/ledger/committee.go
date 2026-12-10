// A committee genesis pins independent validator identities. The ballot protocol
// tolerates crash faults and requires durable, unique signer storage. It does
// not tolerate malicious validators. Three members tolerate one offline signer.
package ledger

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/wallet"
)

// At most 1024 voters per certificate to stay under bounded wire sizes.
// Legacy ballots retain their original five-bit proposer index.
const maxCommitteeMembers = 1024
const MaxPairCommittee = maxCommitteeMembers

type disabledSeats [maxCommitteeMembers / 64]uint64

type Attestation struct {
	Ballot    uint64 `json:"ballot"`
	Member    uint16 `json:"member"`
	PublicKey []byte `json:"public_key"`
	Signature []byte `json:"signature"`
}

func cloneConfig(c Config) Config {
	c.active = append([]string(nil), c.active...)
	c.ValidatorPublicKey = bytes.Clone(c.ValidatorPublicKey)
	c.CommitteeAddresses = append([]string(nil), c.CommitteeAddresses...)
	keys := c.Committee
	c.Committee = nil
	for _, key := range keys {
		c.Committee = append(c.Committee, bytes.Clone(key))
	}
	return c
}

func (c Config) validValidators() bool {
	if c.TestStarter != "" && !c.validTestStarter() {
		return false
	}
	if len(c.CommitteeAddresses) > 0 {
		if len(c.ValidatorPublicKey) != 0 || len(c.Committee) != 0 || len(c.CommitteeAddresses) < c.foundingSeats() || len(c.CommitteeAddresses) > 31 {
			return false
		}
		for i, a := range c.CommitteeAddresses {
			if !wallet.ValidateAddress(a) || (i > 0 && c.CommitteeAddresses[i-1] >= a) {
				return false
			}
		}
		return true
	}
	if len(c.Committee) == 0 {
		return len(c.ValidatorPublicKey) == ed25519.PublicKeySize
	}
	if len(c.ValidatorPublicKey) != 0 || len(c.Committee) < 3 || len(c.Committee) > 31 {
		return false
	}
	for i, key := range c.Committee {
		if len(key) != ed25519.PublicKeySize || (i > 0 && bytes.Compare(c.Committee[i-1], key) >= 0) {
			return false
		}
	}
	return true
}

// Quorum returns the number of distinct committee approvals required for a block.
func (c Config) Quorum() int {
	if c.PairNetwork() {
		return max(2, c.CommitteeSize()/2+1)
	}
	return (2*c.CommitteeSize() + 2) / 3
}

func (c Config) CommitteeSize() int { return len(c.Committee) + len(c.addresses()) }
func (c Config) IsCommittee() bool  { return c.CommitteeSize() != 0 }
func (c Config) CommitteeIndex(pub []byte) (uint16, bool) {
	if len(pub) != ed25519.PublicKeySize {
		return 0, false
	}
	if addresses := c.addresses(); len(addresses) > 0 {
		address := wallet.AddressFromPublicKey(pub)
		i := sort.SearchStrings(addresses, address)
		return uint16(i), i < len(addresses) && addresses[i] == address && i < maxCommitteeMembers && c.bannedSeats[i/64]&(1<<(i%64)) == 0
	}
	i := sort.Search(len(c.Committee), func(i int) bool { return bytes.Compare(c.Committee[i], pub) >= 0 })
	return uint16(i), i < len(c.Committee) && bytes.Equal(c.Committee[i], pub)
}

func (c Config) VerifyAttestation(b Block, a Attestation) bool {
	return c.verifyAttestation(committeeMessage(genesisHash(c), b, a.Ballot), a)
}
func (c Config) verifyAttestation(message []byte, a Attestation) bool {
	i, ok := c.CommitteeIndex(a.PublicKey)
	return ok && i == a.Member && ed25519.Verify(a.PublicKey, message, a.Signature)
}

func committeeMessage(genesis string, b Block, ballot uint64) []byte {
	if (Config{ChainID: b.ChainID}).Rotating() {
		return voteCommitment(genesis, b.Height, b.PreviousHash, b.Hash(), ballot)
	}
	w := newCanonical("IBR/committee/v1/commit")
	w.str(genesis)
	w.str(b.Hash())
	w.u64(ballot)
	return w.Bytes()
}

func (l *Ledger) verifyBlockSignature(b Block) error {
	// Recovery has its own unanimous signed proof set checked in applyRecovery.
	if b.Recovery != nil && b.recoveryOnly() {
		return nil
	}
	cfg := l.activeConfigLocked()
	if cfg.Rotating() && !cfg.CheckApprovals(b) {
		return errors.New("missing rotation-profile approval quorum")
	}
	if !cfg.IsCommittee() {
		if len(b.Certificate) != 0 || !ed25519.Verify(cfg.ValidatorPublicKey, b.signingBytes(), b.Signature) {
			return errors.New("block lacks configured devnet validator signature")
		}
		return nil
	}
	minimum := cfg.Quorum()
	if l.starterOpen() && l.starterBlock(b) {
		minimum = 1
	}
	if len(b.Signature) != 0 || len(b.Certificate) < minimum || len(b.Certificate) > cfg.CommitteeSize() {
		return errors.New("invalid committee certificate size")
	}
	ballot := b.Certificate[0].Ballot
	if !cfg.validBallot(ballot) {
		return errors.New("invalid commit ballot")
	}
	message := committeeMessage(genesisHash(cfg), b, ballot)
	var seen [maxCommitteeMembers]bool
	for _, v := range b.Certificate {
		if v.Ballot != ballot || int(v.Member) >= cfg.CommitteeSize() || seen[v.Member] || !cfg.verifyAttestation(message, v) {
			return errors.New("invalid or duplicate committee attestation")
		}
		seen[v.Member] = true
	}
	if l.starterOpen() && (!seen[cfg.starterIndex()] || (len(b.Certificate) == 1 && BallotMember(ballot) != cfg.starterIndex())) {
		return errors.New("test startup requires the designated first signer")
	}
	return nil
}

// ValidateProposal checks ledger rules before voting. Availability of storage
// proofs and ownership of a requested welcome address are checked by proposers
// and voters in the application layer.
func (l *Ledger) ValidateProposal(b Block, now time.Time) error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if err := l.checkLaunchFreshness(b, now); err != nil {
		return err
	}
	return l.validateProposalLocked(b, now)
}

func (l *Ledger) validateProposalLocked(b Block, now time.Time) error {
	if b.Recovery != nil || !l.cfg.IsCommittee() || len(b.Signature) != 0 || len(b.Certificate) != 0 {
		return errors.New("expected an unsigned committee proposal")
	}
	if err := b.validateShape(); err != nil {
		return err
	}
	_, _, err := l.transition(b, now)
	return err
}

type voteRecord struct {
	Outage    *recoveryJournal `json:"outage,omitempty"`
	Signer    string           `json:"signer,omitempty"`
	Epoch     uint64           `json:"epoch,omitempty"`
	Allocated uint64           `json:"allocated"`
	Promised  uint64           `json:"promised"`
	Accepted  uint64           `json:"accepted"`
	Parent    string           `json:"parent,omitempty"`
	Genesis   string           `json:"genesis"`
	Member    uint16           `json:"member"`
	Height    uint64           `json:"height"`
	Hash      string           `json:"hash"`
	Proposal  Block            `json:"proposal"`
}

type Voter struct {
	mu        sync.Mutex
	file      *os.File
	last      voteRecord
	statePath string
	l         *Ledger
	w         *wallet.Wallet
}

// OpenVoter must always use the same private directory for a validator key.
func OpenVoter(dir string, l *Ledger, w *wallet.Wallet) (*Voter, error) {
	if l == nil || w == nil || dir == "" {
		return nil, errors.New("missing voter inputs")
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	cfg := l.activeConfigLocked()
	pub := w.PublicKey()
	i, member := cfg.CommitteeIndex(pub)
	if !member && !cfg.Rotating() {
		return nil, errors.New("wallet is not a genesis committee member")
	}
	if err := localfs.PrivateDir(dir); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, "committee-voter.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = localfs.LockFile(f); err != nil {
		f.Close()
		return nil, err
	}
	first := voteRecord{Genesis: genesisHash(cfg), Member: uint16(i)}
	if cfg.Rotating() {
		first.Signer = w.Address()
		first.Epoch = l.state.rotationHeight
	}
	v := &Voter{file: f, statePath: filepath.Join(dir, "committee-vote.json"), last: first, l: l, w: w}
	data, err := localfs.Read(v.statePath, MaxBlockJSONBytes+2048+maxCommitteeMembers*96)
	if errors.Is(err, os.ErrNotExist) {
		return v, nil
	}
	// Decode into a zero value. Epoch zero is omitted in founding journals
	// and must not inherit the current epoch from a replayed ledger.
	v.last = voteRecord{}
	if err != nil || json.Unmarshal(data, &v.last) != nil || v.last.Genesis != first.Genesis || v.last.Signer != first.Signer || !v.checkOutageJournal(cfg) || !v.restoreJournal(first, cfg) {
		f.Close()
		return nil, errors.New("cannot establish durable prior vote")
	}
	return v, nil
}

func (v *Voter) Pending(height uint64) (Block, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if height == 0 || v.last.Height != height || v.last.Accepted == 0 {
		return Block{}, false
	}
	return cloneBlock(v.last.Proposal), true
}

// PendingRotation reports an accepted handover that still extends the local tip.
// The journal survives restarts and a subsequent prepare at a higher ballot.
func (v *Voter) PendingRotation() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.l.mu.RLock()
	defer v.l.mu.RUnlock()
	if v.recoveryLocked() {
		return true
	}
	if v.last.Accepted == 0 || v.last.Proposal.Rotation == nil {
		return false
	}
	return v.last.Height == v.l.state.Height+1 && v.last.Parent == v.l.state.Tip
}

func (v *Voter) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.file == nil {
		return nil
	}
	err := v.file.Close()
	v.file = nil
	return err
}

// An old epoch's vote cannot constrain a new height after the handover
// certificate has itself been applied. Never drop a journal from the future,
// from another identity, or covering an as-yet-unresolved height.
func (v *Voter) restoreJournal(first voteRecord, cfg Config) bool {
	if v.last.Epoch == first.Epoch {
		return v.last.Member == first.Member && v.last.valid(cfg)
	}
	if !cfg.Rotating() || v.last.Epoch > first.Epoch || v.last.Height > first.Epoch {
		return false
	}
	v.last = first
	return true
}

// Caller holds voter.mu followed by Ledger.mu for the complete signing
// operation, so a roster change cannot race the membership check.
func (v *Voter) requireActiveLocked() error {
	if v.recoveryLocked() {
		return errors.New("recovery decision already signed at this parent")
	}
	cfg := v.l.activeConfigLocked()
	if !cfg.Rotating() {
		return nil
	}
	member, ok := cfg.CommitteeIndex(v.w.PublicKey())
	if !ok {
		return errors.New("wallet outside current voting committee")
	}
	if v.last.Epoch != v.l.state.rotationHeight {
		first := voteRecord{Genesis: v.last.Genesis, Member: member, Signer: v.w.Address(), Epoch: v.l.state.rotationHeight}
		if !v.restoreJournal(first, cfg) {
			return errors.New("cannot reconcile prior voting epoch")
		}
	}
	if v.last.Member != member || v.last.Signer != v.w.Address() {
		return errors.New("wrong voting identity")
	}
	return nil
}
