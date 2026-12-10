// Package app implements the Brivacoin Vault desktop wallet and storage service.
package app

import (
	"brivacoin.local/ibr/internal/meshcontact"
	"brivacoin.local/ibr/internal/sharedprofile"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/internal/peercontact"
	"brivacoin.local/ibr/pkg/chainnet"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/repair"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/storage"
	"brivacoin.local/ibr/pkg/wallet"
	"github.com/libp2p/go-libp2p/core/peer"
)

type NetworkConfig struct {
	OnionSeeds      []meshcontact.Seed `json:"onion_seeds,omitempty"`
	Transport       string             `json:"transport,omitempty"`
	OnionHost       string             `json:"onion_host,omitempty"`
	ExtraOnions     []string           `json:"extra_onions,omitempty"`
	GenesisID       string             `json:"genesis_id"`
	Version         int                `json:"version"`
	Ledger          ledger.Config      `json:"ledger"`
	AuthorityPeerID string             `json:"authority_peer_id"`
	Bootstrap       []string           `json:"bootstrap"`
	Relays          []string           `json:"relays,omitempty"`
}
type localConfig struct {
	Version         int           `json:"version"`
	Network         NetworkConfig `json:"network"`
	Allocation      int64         `json:"allocation"`
	Listen          []string      `json:"listen"`
	AllowPrivate    bool          `json:"allow_private"`
	Uploaders       []string      `json:"uploaders"`
	BootstrapSeeded bool          `json:"bootstrap_seeded,omitempty"`
}
type Payout struct {
	Time   string `json:"time"`
	Amount string `json:"amount"`
	Detail string `json:"detail"`
}
type FileSummary struct {
	UntilDeleted bool   `json:"untilDeleted"`
	ID           string `json:"id"`
	Name         string `json:"name"`
	Size         int64  `json:"size"`
	Price        string `json:"price"`
	Created      string `json:"created"`
	Status       string `json:"status"`
}

// LedgerOverview uses decimal strings across the desktop boundary; the values
// describe this node's validated history, not a claim of global synchronization.
type LedgerOverview struct {
	Tip                  string `json:"tip"`
	SyncStatus           string `json:"syncStatus"`
	Height               string `json:"height"`
	Minted               string `json:"minted"`
	Burned               string `json:"burned"`
	Circulating          string `json:"circulating"`
	WelcomeRemaining     string `json:"welcomeRemaining"`
	RemainingLifetimeCap string `json:"remainingLifetimeCap"`
}

type State struct {
	LaunchStatus         string                      `json:"launchStatus,omitempty"`
	LaunchHours          int                         `json:"launchHours,omitempty"`
	LaunchPending        string                      `json:"launchPending,omitempty"`
	Rotating             bool                        `json:"rotating"`
	ValidatorStatus      string                      `json:"validatorStatus"`
	ValidatorRounds      uint64                      `json:"validatorRounds"`
	ValidatorSpan        uint64                      `json:"validatorSpan"`
	ValidatorRecent      bool                        `json:"validatorRecent"`
	ValidatorCount       int                         `json:"validatorCount"`
	ValidatorQuorum      int                         `json:"validatorQuorum"`
	CommunityIndependent bool                        `json:"communityIndependent"`
	HourlyPayouts        bool                        `json:"hourlyPayouts"`
	Accrued              string                      `json:"accrued,omitempty"`
	Starting             bool                        `json:"starting,omitempty"`
	SyncPending          bool                        `json:"syncPending,omitempty"`
	StartupError         string                      `json:"startupError,omitempty"`
	Transfers            map[string]TransferSnapshot `json:"transfers,omitempty"`
	PendingTransfers     []PendingTransfer           `json:"pendingTransfers,omitempty"`
	StorageChoice        bool                        `json:"storageChoice"`
	OneTimeStorage       bool                        `json:"oneTimeStorage"`
	StorageUnitRate      string                      `json:"storageUnitRate,omitempty"`
	AllocationMinGB      int64                       `json:"allocationMinGB"`
	AllocationMaxGB      int64                       `json:"allocationMaxGB"`
	Usage                *NodeUsage                  `json:"usage,omitempty"`
	PublicTestnet        bool                        `json:"publicTestnet,omitempty"`
	Overview             *LedgerOverview             `json:"overview,omitempty"`
	Lab                  bool                        `json:"lab"`
	Screen               string                      `json:"screen"`
	Running              bool                        `json:"running"`
	Address              string                      `json:"address"`
	Balance              string                      `json:"balance"`
	Capacity             int64                       `json:"capacity"`
	Used                 int64                       `json:"used"`
	Occupied             int64                       `json:"occupied"`
	PeerID               string                      `json:"peerID"`
	Addresses            []string                    `json:"-"` // Local CLI diagnostics only; do not serialize to the desktop UI.
	ChainID              string                      `json:"chainID"`
	GenesisID            string                      `json:"genesisID"`
	IsValidator          bool                        `json:"isValidator"`
	AutomaticWelcome     bool                        `json:"automaticWelcome"`
	WelcomeClaimed       bool                        `json:"welcomeClaimed"`
	WelcomeStatus        string                      `json:"welcomeStatus"`
	Files                []FileSummary               `json:"files"`
	Payouts              []Payout                    `json:"payouts"`
	Logs                 []string                    `json:"logs"`
	Status               string                      `json:"status"`
}
type WalletPreview struct {
	Mnemonic string `json:"mnemonic"`
	Address  string `json:"address"`
}

type Service struct {
	launchLine    string
	launchHours   int
	launchPending string
	starting      *State // Local-only snapshot while the desktop prepares the running node.
	startupError  string
	fileRoute     fileRoute
	bulk          bulkManager
	payments      walletQueue
	usage         *NodeUsage
	meshSyncOK    bool // Last completed background poll reached a ledger replica.

	runRendezvous func(context.Context, *p2p.Node)
	publicTestnet bool

	lastDeletionAttempt string
	fixedNetwork        *NetworkConfig // verified at desktop startup
	mu                  sync.Mutex
	op                  sync.RWMutex
	spend               sync.Mutex
	fileWork            [64]sync.Mutex
	activeUploads       map[string]context.CancelFunc
	storageWake         chan struct{}
	deliveryWork        [64]sync.Mutex
	quoteMu             sync.Mutex
	dir                 string
	wallet              *wallet.Wallet
	pending             *wallet.Wallet
	cfg                 localConfig
	vault               *storage.Vault
	node                *p2p.Node
	ledger              *ledger.Ledger
	rpc                 *chainnet.Service
	engine              *rewards.Engine
	tracker             *repair.Tracker
	ctx                 context.Context
	cancel              context.CancelFunc
	wg                  sync.WaitGroup
	files               map[string]fileRecord
	quotes              map[string]fileQuote
	payouts             []Payout
	logs                []string
	reportedHeight      uint64
	parcelQuotes        map[string]*pendingParcel
}

func newService(dataDir string) (*Service, error) {
	if dataDir == "" {
		return nil, errors.New("missing data directory")
	}
	abs, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, err
	}
	s := &Service{dir: abs, files: map[string]fileRecord{}, quotes: map[string]fileQuote{}}
	s.runRendezvous = s.participantRendezvous
	return s, nil
}

func (s *Service) GenerateWallet() (WalletPreview, error) {
	s.op.Lock()
	defer s.op.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.node != nil {
		return WalletPreview{}, errors.New("node is already running")
	}
	if _, err := os.Stat(filepath.Join(s.dir, "wallet.enc")); err == nil {
		return WalletPreview{}, errors.New("unlock the existing wallet")
	}
	w, err := wallet.Generate()
	if err != nil {
		return WalletPreview{}, err
	}
	s.pending = w
	return WalletPreview{w.Mnemonic(), w.Address()}, nil
}
func (s *Service) RestoreWallet(mnemonic string) (WalletPreview, error) {
	s.op.Lock()
	defer s.op.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.node != nil {
		return WalletPreview{}, errors.New("node is already running")
	}
	if _, err := os.Stat(filepath.Join(s.dir, "wallet.enc")); err == nil {
		return WalletPreview{}, errors.New("unlock the existing wallet")
	}
	w, err := wallet.FromMnemonic(mnemonic, "")
	if err != nil {
		return WalletPreview{}, err
	}
	s.pending = w
	return WalletPreview{w.Mnemonic(), w.Address()}, nil
}

func (s *Service) State() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.starting != nil {
		return *s.starting
	}
	state := State{StartupError: s.startupError, Screen: "setup", Balance: "0.00000000", Files: []FileSummary{}, Payouts: append([]Payout(nil), s.payouts...), Logs: append([]string(nil), s.logs...), Addresses: []string{}}
	state.Transfers = s.bulk.snapshots()
	state.AllocationMinGB = int64(allocationFloorGB(s.fixedNetwork))
	if s.node == nil {
		state.AllocationMaxGB = maximumGB(s.dir, 0)
	}
	if s.fixedNetwork != nil {
		state.PublicTestnet = s.publicTestnet
		state.HourlyPayouts = s.fixedNetwork.Ledger.HourlyPayouts()
		state.Rotating = s.fixedNetwork.Ledger.Rotating()
		if state.HourlyPayouts {
			state.GenesisID = s.fixedNetwork.GenesisID
			state.ChainID = s.fixedNetwork.Ledger.ChainID
		}
		state.Lab = s.fixedNetwork.Ledger.IsLab()
		state.StorageChoice = s.fixedNetwork.Ledger.StorageChoice()
		state.OneTimeStorage = s.fixedNetwork.Ledger.OneTimeStorage()
		state.AutomaticWelcome = s.fixedNetwork.Ledger.AutomaticWelcome()
	}
	if _, err := os.Stat(filepath.Join(s.dir, "wallet.enc")); err == nil {
		state.Screen = "unlock"
	}
	if s.node == nil {
		return state
	}
	cfg := s.ledger.Config()
	state.Lab = cfg.IsLab()
	state.StorageChoice = cfg.StorageChoice()
	state.OneTimeStorage = cfg.OneTimeStorage()
	state.StorageUnitRate = ledger.FormatAmount(s.ledger.StorageUnitRate())
	state.AutomaticWelcome = cfg.AutomaticWelcome()
	state.Screen = "dashboard"
	state.Running = true
	state.SyncPending = s.publicTestnet && cfg.IsCommittee() && (!s.meshSyncOK || s.node.Peers() == 0)
	state.Usage = s.usage
	state.Address = s.wallet.Address()
	state.PendingTransfers = s.payments.summaries()
	account, totals := s.ledger.WalletTotals(state.Address)
	state.Balance = ledger.FormatAmount(account.Balance)
	state.HourlyPayouts = cfg.HourlyPayouts()
	if state.HourlyPayouts {
		state.Accrued = ledger.FormatAmount(account.Accrued)
	}
	state.Overview = &LedgerOverview{
		Tip:                  totals.Tip,
		SyncStatus:           "Waiting for a peer",
		Height:               fmt.Sprintf("%d", totals.Height),
		Minted:               ledger.FormatAmount(totals.Minted),
		Burned:               ledger.FormatAmount(totals.Burned),
		Circulating:          ledger.FormatAmount(totals.Circulating),
		WelcomeRemaining:     ledger.FormatAmount(cfg.WelcomeRemaining(totals.WelcomeIssued)),
		RemainingLifetimeCap: ledger.FormatAmount(ledger.MaxSupply - totals.Minted),
	}
	stats := s.vault.Stats()
	state.Capacity = stats.Capacity
	state.AllocationMinGB = max(int64(allocationFloorGB(&s.cfg.Network)), (stats.MinimumCapacity()+decimalGB-1)/decimalGB)
	state.AllocationMaxGB = maximumGB(s.dir, stats.Capacity)
	state.Used = stats.Used
	state.Occupied = stats.Occupied
	state.PeerID = s.node.ID()
	state.Addresses = s.node.Addresses() // Local CLI only; excluded from JSON.
	state.ChainID = s.cfg.Network.Ledger.ChainID
	state.GenesisID = chainnet.GenesisID(s.cfg.Network.Ledger)
	state.IsValidator = s.engine != nil
	if cfg.Rotating() {
		s.setValidatorState(&state, cfg)
		state.LaunchStatus = s.launchLine
		state.LaunchHours, state.LaunchPending = s.launchHours, s.launchPending
	}
	state.WelcomeClaimed = account.Welcomed
	grant := "1 IBR"
	if cfg.WelcomeGrant() == 10*ledger.AtomsPerIBR {
		grant = "10 experimental IBR"
	}
	switch {
	case state.WelcomeClaimed:
		state.WelcomeStatus = grant + " confirmed for this wallet."
	case cfg.WelcomeRemaining(totals.WelcomeIssued) < cfg.WelcomeGrant():
		state.WelcomeStatus = "The welcome pool has been fully claimed."
	case state.AutomaticWelcome:
		state.WelcomeStatus = "Waiting for the network to confirm your 1 IBR activation bonus."
	default:
		state.WelcomeStatus = "Claim " + grant + " once for this wallet."
	}
	state.Status = "Waiting for peers"
	if s.node.Peers() > 0 {
		state.Status = "Online"
		state.Overview.SyncStatus = "Peer connected · awaiting ledger sync"
		if s.meshSyncOK {
			state.Overview.SyncStatus = "Last synchronization with a peer succeeded"
		} else if s.engine != nil && !cfg.IsCommittee() {
			state.Overview.SyncStatus = "Local signing node"
		}
		if cfg.IsCommittee() && !s.meshSyncOK {
			state.Status = "Peer connected · ledger sync pending"
		}
	}
	slot := s.currentSlot(time.Now())
	waitingPayment := false
	for _, f := range s.files {
		if waitingOnStorage(f, account.Nonce, slot) {
			waitingPayment = true
			break
		}
	}
	for _, f := range s.files {
		status := f.Status
		if f.QueuedUpload && !f.NeedsQuote {
			status = "Upload pending · encrypted locally, queued for approval"
			if waitingPayment {
				status = "Upload pending · encrypted locally, waiting for the previous payment"
			}
		}
		if s.ledger.StoragePaidBy(f.Lease.ID, state.Address) && f.PendingUpload == nil {
			status = "Stored · payment confirmed"
		}
		if state.Lab && !f.Puzzle && !f.NeedsQuote && !f.QueuedUpload && f.PendingUpload == nil && len(f.Placements) > 0 {
			minimum := 4
			for _, placement := range f.Placements {
				if len(placement.Replicas) < minimum {
					minimum = len(placement.Replicas)
				}
			}
			if minimum == 1 {
				status += " · one copy only (no redundancy)"
			} else if minimum > 1 {
				status += fmt.Sprintf(" · %d copies per shard", minimum)
			}
		}
		if f.Lease.EndSlot <= slot {
			status = "Lease expired · retention not guaranteed"
		}
		if f.RevisionPending || f.PlacementsDirty {
			status = "Repaired · updating lease"
		}
		if (f.PendingUpload != nil || f.ReservedUpload && !f.NeedsQuote) && len(f.Placements) > 0 {
			status = uploadReceiptStatus(f)
		}
		if f.Deletion != nil {
			status = f.Deletion.status()
		}
		status = s.puzzleStatus(&f, status)
		state.Files = append(state.Files, FileSummary{f.Lease.UntilDeleted, f.ID, f.Name, f.Size, f.Price, f.Created, status})
	}
	sort.Slice(state.Files, func(i, j int) bool { return state.Files[i].Created > state.Files[j].Created })
	return state
}

func randomID(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func decodeConfig(data []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing configuration data")
	}
	return nil
}

func validateNetwork(c NetworkConfig) error {
	if c.Transport != sharedprofile.TorRelay && (c.OnionHost != "" || len(c.ExtraOnions) != 0) {
		return errors.New("onion routes require the Tor transport")
	}
	if c.Transport != "" {
		if c.Transport != sharedprofile.Internet && c.Transport != sharedprofile.TorRelay && c.Transport != sharedprofile.TorMesh {
			return errors.New("unknown network transport")
		}
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		if _, err = sharedprofile.Parse(raw); err != nil {
			return err
		}
		for _, endpoints := range [][]string{c.Bootstrap, c.Relays} {
			for _, endpoint := range endpoints {
				if err := p2p.ValidateEndpoint(endpoint, c.Transport == sharedprofile.TorRelay); err != nil {
					return err
				}
			}
		}
	}
	if c.Version != ledger.ProtocolVersion || len(c.Bootstrap) > 32 || len(c.Relays) > 16 {
		return errors.New("invalid network configuration")
	}
	if _, err := ledger.New(c.Ledger); err != nil {
		return err
	}
	if c.GenesisID != chainnet.GenesisID(c.Ledger) {
		return errors.New("genesis fingerprint differs from the network parameters")
	}
	if c.Ledger.IsCommittee() {
		if c.AuthorityPeerID != "" {
			return errors.New("committee networks cannot pin a single voting identity")
		}
		return nil
	}
	if _, err := peer.Decode(c.AuthorityPeerID); err != nil {
		return err
	}
	return nil
}

func (s *Service) StartNode(password string, allocationGB int, bootstrapText, networkConfigPath string) (State, error) {
	s.op.Lock()
	defer s.op.Unlock()
	if err := s.checkFixedArguments(bootstrapText, networkConfigPath); err != nil {
		return State{}, err
	}
	s.mu.Lock()
	if s.node != nil {
		s.mu.Unlock()
		return State{}, errors.New("node is already running")
	}
	w := s.pending
	s.mu.Unlock()
	if w == nil {
		return State{}, errors.New("generate or restore and confirm a recovery phrase first")
	}
	if len(password) < 12 {
		return State{}, errors.New("choose a password of at least 12 characters")
	}
	if floor := allocationFloorGB(s.fixedNetwork); allocationGB < floor || allocationGB > 16000 {
		return State{}, fmt.Errorf("allocation must be %d through 16000 decimal GB", floor)
	}
	if err := localfs.PrivateDir(s.dir); err != nil {
		return State{}, err
	}
	for _, name := range []string{"wallet.enc", "node.json", "vault.dat", "ledger.json"} {
		if _, err := os.Lstat(filepath.Join(s.dir, name)); err == nil {
			return State{}, errors.New("existing node state detected; unlock it instead")
		} else if !os.IsNotExist(err) {
			return State{}, err
		}
	}
	cfg, err := s.applySharedNetwork(localConfig{Version: 2, Allocation: int64(allocationGB) * decimalGB})
	if err != nil {
		return State{}, err
	}
	if err := validateNetwork(cfg.Network); err != nil {
		return State{}, err
	}
	if allocationGB < allocationFloorGB(&cfg.Network) {
		return State{}, errors.New("this network requires a reservation of at least 10 GB")
	}
	v, err := storage.Create(filepath.Join(s.dir, "vault.dat"), cfg.Allocation)
	if err != nil {
		return State{}, err
	}
	created := []string{filepath.Join(s.dir, "vault.dat")}
	committed := false
	defer func() {
		if !committed {
			_ = v.Close()
			for _, p := range created {
				_ = os.Remove(p)
			}
		}
	}()
	l, err := ledger.New(cfg.Network.Ledger)
	if err != nil {
		return State{}, err
	}
	if err = w.Save(filepath.Join(s.dir, "wallet.enc"), password); err != nil {
		return State{}, err
	}
	created = append(created, filepath.Join(s.dir, "wallet.enc"))
	if err = l.Save(filepath.Join(s.dir, "ledger.json")); err != nil {
		return State{}, err
	}
	created = append(created, filepath.Join(s.dir, "ledger.json"))
	if err = s.start(w, cfg, v, l); err != nil {
		return State{}, err
	}
	if err = s.saveConfig(); err != nil {
		_ = s.stop()
		return State{}, err
	}
	created = append(created, filepath.Join(s.dir, "node.json"))
	committed = true
	s.mu.Lock()
	s.pending = nil
	s.mu.Unlock()
	s.launch()
	s.log("Node started. Rewards require network confirmation.")
	return s.State(), nil
}

func (s *Service) Unlock(password string) (State, error) {
	s.op.Lock()
	defer s.op.Unlock()
	return s.unlock(password)
}

func (s *Service) openWallet(password string) (*wallet.Wallet, localConfig, error) {
	if s.fixedNetwork == nil {
		return nil, localConfig{}, errors.New("missing verified public profile")
	}
	s.mu.Lock()
	running := s.node != nil
	s.mu.Unlock()
	if running {
		return nil, localConfig{}, errors.New("node already running")
	}
	w, err := wallet.Load(filepath.Join(s.dir, "wallet.enc"), password)
	if err != nil {
		return nil, localConfig{}, err
	}
	var cfg localConfig
	data, err := localfs.Read(filepath.Join(s.dir, "node.json"), 1<<20)
	if err != nil {
		return nil, localConfig{}, err
	}
	if err = decodeConfig(data, &cfg); err != nil {
		return nil, localConfig{}, err
	}
	if cfg.Version != 2 {
		return nil, localConfig{}, errors.New("unsupported node configuration")
	}
	if err = validateNetwork(cfg.Network); err != nil {
		return nil, localConfig{}, err
	}
	cfg, err = s.applySharedNetwork(cfg)
	if err != nil {
		return nil, localConfig{}, err
	}
	return w, cfg, nil
}

func (s *Service) unlock(password string) (State, error) {
	w, cfg, err := s.openWallet(password)
	if err != nil {
		return State{}, err
	}
	return s.finishUnlock(w, cfg)
}

func (s *Service) finishUnlock(w *wallet.Wallet, cfg localConfig) (State, error) {
	l, err := ledger.Load(filepath.Join(s.dir, "ledger.json"), cfg.Network.Ledger)
	if err != nil {
		return State{}, err
	}
	s.mu.Lock()
	if s.starting != nil {
		s.starting.Balance = ledger.FormatAmount(l.Balance(w.Address()))
		s.starting.Status = "Opening local storage"
	}
	s.mu.Unlock()
	v, err := storage.Open(filepath.Join(s.dir, "vault.dat"))
	if err != nil {
		return State{}, err
	}
	if actual := v.Stats().Capacity; actual != cfg.Allocation {
		// The verified vault header is authoritative if shutdown interrupted a resize.
		cfg.Allocation = actual
		if err := writeNodeConfig(s.dir, cfg); err != nil {
			v.Close()
			return State{}, err
		}
	}
	if err = s.start(w, cfg, v, l); err != nil {
		v.Close()
		return State{}, err
	}
	s.launch()
	s.log("Wallet unlocked. Synchronizing the network ledger.")
	return s.State(), nil
}

func (s *Service) start(w *wallet.Wallet, cfg localConfig, v *storage.Vault, l *ledger.Ledger) error {
	if err := validateNetwork(cfg.Network); err != nil {
		return err
	}
	if chainnet.GenesisID(l.Config()) != cfg.Network.GenesisID {
		return errors.New("ledger and node configuration have different genesis commitments")
	}
	ctx, cancel := context.WithCancel(context.Background())
	key, err := w.DeriveKey("p2p-identity", nil)
	if err != nil {
		cancel()
		return err
	}
	defer clear(key[:])
	var boot []string
	for _, a := range cfg.Network.Bootstrap {
		if !strings.HasSuffix(a, "/p2p/"+cfg.Network.AuthorityPeerID) || !bytesEqual(w.PublicKey(), cfg.Network.Ledger.ValidatorPublicKey) {
			boot = append(boot, a)
		}
	}
	var contactBook *peercontact.Book
	participantOnion := walletRendezvousEnabled(cfg.Network)
	if participantOnion {
		contactBook, err = peercontact.Open(filepath.Join(s.dir, "wallet-contacts.json"), cfg.Network.GenesisID)
		if err != nil {
			s.log("Saved wallet contacts unavailable. Discovering contacts from the network.")
			contactBook, err = peercontact.Open("", cfg.Network.GenesisID)
			if err != nil {
				cancel()
				return err
			}
		}
	}
	n, err := p2p.New(ctx, p2p.Config{ParticipantOnion: participantOnion, OnionSeeds: cfg.Network.OnionSeeds, ContactBook: contactBook, Listen: cfg.Listen, Bootstrap: boot, Relays: cfg.Network.Relays, Vault: v, Identity: key[:], Network: cfg.Network.Ledger.ChainID, GenesisHash: chainnet.GenesisID(cfg.Network.Ledger), AllowPrivate: cfg.AllowPrivate, WriteAllowlist: cfg.Uploaders, RetryBootstrap: s.fixedNetwork != nil || cfg.Network.Transport != "", RelayOnly: cfg.Network.Transport != "", CachePath: filepath.Join(s.dir, "routing-hints.json"), LANOnly: s.fixedNetwork != nil && cfg.Network.Transport == ""})
	if err != nil {
		cancel()
		return err
	}
	failed := true
	defer func() {
		if failed {
			cancel()
			n.Close()
		}
	}()
	var engine *rewards.Engine
	signer := w
	committeeMember := cfg.Network.Ledger.IsCommittee() && cfg.Network.Ledger.Rotating()
	if committeeMember || bytesEqual(w.PublicKey(), cfg.Network.Ledger.ValidatorPublicKey) {
		if !committeeMember && n.ID() != cfg.Network.AuthorityPeerID {
			return errors.New("validator network identity mismatch")
		}
		engine, err = rewards.New(rewards.Config{Ledger: l, Signer: signer, Verifier: n, LedgerPath: filepath.Join(s.dir, "ledger.json"), StatePath: filepath.Join(s.dir, "coordinator.enc")})
		if err != nil {
			return err
		}
	}
	rpc, err := chainnet.New(n, w, l, engine, filepath.Join(s.dir, "ledger.json"))
	if err != nil {
		return err
	}
	if committeeMember {
		voter, e := ledger.OpenVoter(filepath.Join(s.dir, "committee"), l, signer)
		if e != nil {
			rpc.Close()
			return e
		}
		if e = rpc.EnableCommittee(voter, signer); e != nil {
			voter.Close()
			rpc.Close()
			return e
		}
	}
	rpc.EnableAutomaticUploads(cfg.Network.AuthorityPeerID)
	tracker, err := repair.LoadTracker(filepath.Join(s.dir, "uptime.json"), repair.DefaultMaxObservationGap)
	if os.IsNotExist(err) {
		tracker = repair.NewTracker(repair.DefaultMaxObservationGap)
	} else if err != nil {
		rpc.Close()
		return err
	}
	files, err := loadCatalog(filepath.Join(s.dir, "catalog.enc"), w)
	if err != nil {
		rpc.Close()
		return err
	}
	for _, f := range files {
		if f.Lease.Verify(cfg.Network.Ledger) != nil {
			rpc.Close()
			return errors.New("catalog belongs to another network")
		}
	}
	payments, err := loadWalletQueue(s.dir, w, cfg.Network.Ledger)
	if err != nil {
		rpc.Close()
		return err
	}
	s.mu.Lock()
	s.payments = payments
	s.wallet = w
	s.cfg = cfg
	s.vault = v
	s.node = n
	n.SetPriority(&s.bulk.priority)
	s.meshSyncOK = false
	s.ledger = l
	s.rpc = rpc
	s.engine = engine
	s.tracker = tracker
	s.ctx = ctx
	s.cancel = cancel
	s.files = files
	s.storageWake = make(chan struct{}, 1)
	s.quotes = map[string]fileQuote{}
	s.parcelQuotes = nil
	s.reportedHeight = 0
	s.payouts = nil
	s.mu.Unlock()
	s.loadFileTransport()
	failed = false
	return nil
}

func (s *Service) launch() {
	s.wg.Add(1)
	go s.trackUsage(s.ctx, s.dir, s.node)
	s.wg.Add(1)
	go s.background(s.ctx)
	s.wg.Add(1)
	go s.deliverPending(s.ctx)
	s.wg.Add(1)
	go s.resumeStorageQueue(s.ctx)
	s.wg.Add(1)
	go s.resumeFileDeletions(s.ctx)
	if s.cfg.Network.Ledger.HourlyPayouts() && s.cfg.Network.Ledger.IsCommittee() {
		s.wg.Add(1)
		go s.spreadLoop(s.ctx)
	}
	s.wg.Add(1)
	go s.resumeWalletPayments(s.ctx)

	if (s.engine == nil || s.cfg.Network.Ledger.IsCommittee()) && s.cfg.Network.Ledger.AutomaticWelcome() {
		s.wg.Add(1)
		go s.activateWallet(s.ctx)
	}
	if walletRendezvousEnabled(s.cfg.Network) {
		s.wg.Add(1)
		go func(ctx context.Context, node *p2p.Node) {
			defer s.wg.Done()
			s.runRendezvous(ctx, node)
		}(s.ctx, s.node)
	}
	if s.engine != nil || s.cfg.Network.Ledger.IsCommittee() {
		s.wg.Add(1)
		go s.delegatedRepairLoop(s.ctx)
	}
}

func bytesEqual(a, b []byte) bool {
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
func (s *Service) saveConfig() error {
	s.mu.Lock()
	cfg := s.cfg
	s.mu.Unlock()
	return writeNodeConfig(s.dir, cfg)
}
func (s *Service) log(message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs = append(s.logs, time.Now().UTC().Format("15:04:05")+"  "+message)
	if len(s.logs) > 100 {
		s.logs = s.logs[len(s.logs)-100:]
	}
}

func (s *Service) Close() error {
	s.mu.Lock()
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.op.Lock()
	defer s.op.Unlock()
	return s.stop()
}
func (s *Service) stop() error {
	s.mu.Lock()
	cancel := s.cancel
	rpc := s.rpc
	n := s.node
	v := s.vault
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.wg.Wait()
	if rpc != nil {
		rpc.Close()
	}
	var err error
	if n != nil {
		err = n.Close()
	}
	if v != nil {
		if e := v.Close(); err == nil {
			err = e
		}
	}
	s.mu.Lock()
	s.node = nil
	s.launchLine = ""
	s.launchHours, s.launchPending = 0, ""
	s.startupError = ""
	s.meshSyncOK = false
	s.fileRoute.mode.Store("tor")
	s.payments = walletQueue{}
	s.usage = nil
	s.rpc = nil
	s.engine = nil
	s.ledger = nil
	s.storageWake = nil
	s.vault = nil
	s.wallet = nil
	s.pending = nil
	s.cancel = nil
	s.files = map[string]fileRecord{}
	s.quotes = map[string]fileQuote{}
	s.parcelQuotes = nil
	s.mu.Unlock()
	return err
}

func (s *Service) currentSlot(now time.Time) uint64 {
	delta := now.Unix() - s.cfg.Network.Ledger.GenesisTime
	if delta < 0 {
		return 0
	}
	return uint64(delta / s.cfg.Network.Ledger.SlotSeconds())
}

// DataDir is for local tooling only; never transmitted to any peer.
func (s *Service) DataDir() string { return s.dir }

func (s *Service) assertRunning() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.node == nil {
		return fmt.Errorf("unlock and start the node first")
	}
	return nil
}
