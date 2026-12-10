// Package rewards is the explicitly trusted devnet proof coordinator. Merkle
// sampling is NOT a permissionless consensus algorithm or proof of unique disk.
package rewards

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/storage"
	"brivacoin.local/ibr/pkg/wallet"
	"github.com/libp2p/go-libp2p/core/peer"
)

const (
	MonthSlots     = policy.MonthHours
	MaxAssignments = 16384
	MaxLeases      = 256
)

// Assignment commits to one complete ciphertext shard on one authenticated
// peer, with a wallet address verified by a signed peer/wallet binding.
type Assignment struct {
	Hash      string   `json:"hash"`
	Root      string   `json:"root"`
	Size      uint32   `json:"size"`
	PeerID    string   `json:"peer_id"`
	Address   string   `json:"address"`
	Addresses []string `json:"addresses"`
}

type Lease struct {
	// Optional systematic erasure layout. Its omission keeps the exact
	// canonical bytes of previously signed leases.
	RecoveryHosts  uint8  `json:"recovery_hosts,omitempty"`
	Version        uint8  `json:"version"`
	Revision       uint64 `json:"revision"`
	ID             string `json:"id"`
	ChainID        string `json:"chain_id"`
	GenesisID      string `json:"genesis_id"`
	OwnerPublicKey []byte `json:"owner_public_key"`
	LogicalBytes   uint64 `json:"logical_bytes"`
	StartSlot      uint64 `json:"start_slot"`
	EndSlot        uint64 `json:"end_slot"`
	UntilDeleted   bool   `json:"until_deleted,omitempty"`
	// AutoRepair delegates replication of the signed ciphertext commitments to
	// this genesis's proof coordinator, within this funded term and the ordinary
	// per-shard and per-file holder limits. It conveys no wallet signing key.
	AutoRepair bool `json:"auto_repair,omitempty"`
	// SpreadRoute is owner consent to add bounded encrypted recovery pieces.
	// Omitting it preserves the canonical bytes of existing signed contracts.
	SpreadRoute string `json:"spread_route,omitempty"`
	// StandbyPeers permits a specific offline committee seat to pull copies
	// after payment. It neither edits fee recipients nor proves live storage.
	StandbyPeers []string     `json:"standby_peers,omitempty"`
	Assignments  []Assignment `json:"assignments"`
	Signature    []byte       `json:"signature"`
}

func (l Lease) initialCommitment() string {
	l.ID = ""
	digest := sha256.Sum256(l.signingBytes())
	return hex.EncodeToString(digest[:])
}

func (l Lease) Owner() string {
	return wallet.AddressFromPublicKey(ed25519.PublicKey(l.OwnerPublicKey))
}
func (l Lease) signingBytes() []byte {
	l.Signature = nil
	b, _ := json.Marshal(l)
	return append([]byte("IBR/v5/lease\x00"), b...)
}

// Sign binds new leases to one complete genesis. Existing leases cannot be
// silently retargeted while their owner is signing a repair revision.
func (l *Lease) Sign(cfg ledger.Config, w *wallet.Wallet) error {
	if w == nil {
		return errors.New("nil lease signing wallet")
	}
	if _, err := ledger.New(cfg); err != nil {
		return err
	}
	genesis := ledger.GenesisID(cfg)
	if (l.ChainID != "" && l.ChainID != cfg.ChainID) || (l.GenesisID != "" && l.GenesisID != genesis) {
		return errors.New("cannot change existing lease genesis")
	}
	if !cfg.StorageChoice() {
		l.UntilDeleted = cfg.OneTimeStorage()
	}
	l.Version = ledger.ProtocolVersion
	l.ChainID = cfg.ChainID
	l.GenesisID = genesis
	l.OwnerPublicKey = w.PublicKey()
	if cfg.IsCommittee() && l.Revision == 0 {
		l.ID = l.initialCommitment()
	}
	l.Signature = w.Sign(l.signingBytes())
	return l.Verify(cfg)
}

func validHash(s string) bool {
	if len(s) != 64 || s != strings.ToLower(s) {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil
}

// Verify checks both the owner's signature and the selected network genesis.
func (l Lease) Verify(cfg ledger.Config) error {
	if l.SpreadRoute != "" && (!cfg.IsCommittee() || !cfg.IsLab() || !cfg.StorageChoice()) {
		return errors.New("distribution requires a committee storage network")
	}
	if len(l.StandbyPeers) != 0 && !standbyNetwork(cfg) {
		return errors.New("standby copies require the three-seat lab network")
	}
	if l.ChainID != cfg.ChainID || l.GenesisID != ledger.GenesisID(cfg) {
		return errors.New("lease belongs to a different genesis")
	}
	if !cfg.AcceptsTerm(l.UntilDeleted) || cfg.StorageChoice() && l.EndSlot != cfg.LeaseEndForTerm(l.StartSlot, l.UntilDeleted) {
		return errors.New("lease billing term differs from genesis")
	}
	if cfg.IsCommittee() && l.Revision == 0 && l.ID != l.initialCommitment() {
		return errors.New("committee payment must bind the exact initial lease")
	}
	return l.VerifySignature()
}

// VerifySignature validates a self-contained recovery record before a network
// is selected. It does not authorize admission to any network: network callers
// must use Verify with their pinned Config instead.
func (l Lease) VerifySignature() error {
	if l.Version != ledger.ProtocolVersion || !validChainID(l.ChainID) || !validHash(l.GenesisID) || !validHash(l.ID) || len(l.OwnerPublicKey) != ed25519.PublicKeySize || len(l.Signature) != ed25519.SignatureSize {
		return errors.New("invalid signed lease header")
	}
	if l.UntilDeleted && l.EndSlot != ^uint64(0) {
		return errors.New("upfront lease must remain active until revoked")
	}
	if l.EndSlot <= l.StartSlot || (!l.UntilDeleted && l.EndSlot-l.StartSlot > policy.MonthlyLeaseSlots(l.ChainID)) || l.LogicalBytes > policy.MaxUploadBytes || len(l.Assignments) < 1 || len(l.Assignments) > MaxAssignments {
		return errors.New("invalid lease duration or size")
	}
	if !ed25519.Verify(l.OwnerPublicKey, l.signingBytes(), l.Signature) {
		return errors.New("invalid lease signature")
	}
	if err := l.verifyPlacements(); err != nil {
		return err
	}
	if err := l.checkSpread(); err != nil {
		return err
	}
	return l.validateStandby()
}

func (l Lease) verifyPlacements() error {
	if len(l.Assignments) == 0 || len(l.Assignments) > MaxAssignments {
		return errors.New("invalid assignment count")
	}
	groups := map[string][]Assignment{}
	seen := map[string]bool{}
	hosts := map[string]bool{}
	for _, a := range l.Assignments {
		if !validHash(a.Hash) || !validHash(a.Root) || a.Size == 0 || a.Size > storage.ShardSize || !wallet.ValidateAddress(a.Address) || len(a.Addresses) > 8 {
			return errors.New("invalid shard commitment")
		}
		if _, err := peer.Decode(a.PeerID); err != nil {
			return errors.New("invalid committed peer")
		}
		for _, addr := range a.Addresses {
			if len(addr) > 512 {
				return errors.New("peer address too long")
			}
		}
		hosts[a.PeerID] = true
		if len(hosts) > policy.MaxUploadHosts {
			return errors.New("lease exceeds ten distinct storage peers")
		}
		key := a.PeerID + "/" + a.Hash
		if seen[key] {
			return errors.New("duplicate peer/shard commitment")
		}
		seen[key] = true
		g := groups[a.Hash]
		if len(g) > 0 && (g[0].Size != a.Size || g[0].Root != a.Root) {
			return errors.New("conflicting shard commitments")
		}
		groups[a.Hash] = append(g, a)
	}
	var encryptedBytes uint64
	for _, g := range groups {
		if len(g) < 1 || len(g) > policy.MaxShardCopies {
			return errors.New("every shard requires one to four distinct hosts")
		}
		encryptedBytes += uint64(g[0].Size)
	}
	if l.RecoveryHosts != 0 {
		n := int(l.RecoveryHosts)
		stripes, k := policy.RecoveryLayout(int64(l.LogicalBytes), n, storage.ShardSize-16)
		if stripes == 0 || n != len(hosts) || len(l.Assignments) != n*stripes || len(groups) != len(l.Assignments) || l.AutoRepair || len(l.StandbyPeers) > 0 || l.Revision != 0 {
			return errors.New("invalid recovery lease layout")
		}
		for i, a := range l.Assignments {
			if int(a.Size) != policy.RecoveryPieceBytes(int64(l.LogicalBytes), n, stripes, k, i) || a.PeerID != l.Assignments[i%n].PeerID || a.Address != l.Assignments[i%n].Address {
				return errors.New("invalid recovery assignment")
			}
		}
		return nil
	}
	// AES-GCM has a 16-byte tag per shard; ciphertext must cover the signed
	// logical size. Exact structure is additionally checked by the file owner.
	if encryptedBytes < l.LogicalBytes || encryptedBytes-l.LogicalBytes != 16*uint64(len(groups)) {
		return errors.New("logical and ciphertext sizes disagree")
	}
	return nil
}

func validChainID(value string) bool {
	if len(value) < 3 || len(value) > 64 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

// MonthlyPrice is 0.50 IBR per 100 decimal GB per 30 days, including replicas.
func MonthlyPrice(logicalBytes uint64) (ledger.Amount, error) {
	value, err := policy.StoragePrice(logicalBytes)
	return ledger.Amount(value), err
}

func (l Lease) Weights() []ledger.HostWeight {
	m := map[string]uint64{}
	for _, a := range l.Assignments {
		m[a.Address] += uint64(a.Size)
	}
	return weights(m)
}

func weights(m map[string]uint64) []ledger.HostWeight {
	w := make([]ledger.HostWeight, 0, len(m))
	for a, b := range m {
		if b > 0 {
			w = append(w, ledger.HostWeight{Address: a, Bytes: b})
		}
	}
	sort.Slice(w, func(i, j int) bool { return w[i].Address < w[j].Address })
	return w
}

func sameWeights(a, b []ledger.HostWeight) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
