package ledger

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

const (
	Transfer                = "transfer"
	StoragePayment          = "storage_payment"
	PrivateDelivery         = "private_delivery"
	MaxHostWeights          = 4096
	MaxTransactionsPerBlock = 1000
)

// Transaction contains only signed, deterministic fields. A sender's nonce
// starts at 1 and must equal the account's previous nonce plus 1.
type Transaction struct {
	Version       uint8        `json:"version"`
	ChainID       string       `json:"chain_id"`
	GenesisID     string       `json:"genesis_id"`
	Kind          string       `json:"kind"`
	PublicKey     []byte       `json:"public_key"`
	To            string       `json:"to,omitempty"`
	Amount        Amount       `json:"amount"`
	Nonce         uint64       `json:"nonce"`
	ContractID    string       `json:"contract_id,omitempty"`
	StorageTerm   uint8        `json:"storage_term,omitempty"`
	StorageBytes  uint64       `json:"storage_bytes,omitempty"`
	DeliveryBytes uint64       `json:"delivery_bytes,omitempty"`
	Hosts         []HostWeight `json:"hosts,omitempty"`
	VotePrice     Amount       `json:"vote_price,omitempty"`
	VoteWindow    uint64       `json:"vote_window,omitempty"`
	Signature     []byte       `json:"signature"`
}

func NewTransfer(cfg Config, w *wallet.Wallet, to string, amount Amount, nonce uint64) (Transaction, error) {
	if err := validateConfig(cfg); err != nil {
		return Transaction{}, err
	}
	tx := Transaction{Version: ProtocolVersion, ChainID: cfg.ChainID, GenesisID: GenesisID(cfg), Kind: Transfer, To: to, Amount: amount, Nonce: nonce}
	err := tx.Sign(w)
	return tx, err
}

func NewStoragePayment(cfg Config, w *wallet.Wallet, amount Amount, nonce uint64, contractID string, hosts []HostWeight) (Transaction, error) {
	if cfg.StorageChoice() {
		return Transaction{}, errors.New("a storage term and file size are required")
	}
	return newStoragePayment(cfg, w, amount, nonce, contractID, hosts, 0, 0)
}

func newStoragePayment(cfg Config, w *wallet.Wallet, amount Amount, nonce uint64, contractID string, hosts []HostWeight, size uint64, term uint8) (Transaction, error) {
	if err := validateConfig(cfg); err != nil {
		return Transaction{}, err
	}
	hosts = append([]HostWeight(nil), hosts...)
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Address < hosts[j].Address })
	tx := Transaction{Version: ProtocolVersion, ChainID: cfg.ChainID, GenesisID: GenesisID(cfg), Kind: StoragePayment, Amount: amount, Nonce: nonce, ContractID: contractID, Hosts: hosts, StorageTerm: term, StorageBytes: size}
	err := tx.Sign(w)
	return tx, err
}

// NewPrivateDelivery commits to the exact encrypted envelope and recipient.
// Amount is the mandatory burn plus an optional monetary gift to the recipient.
func NewPrivateDelivery(cfg Config, w *wallet.Wallet, to, commitment string, size uint64, gift Amount, nonce uint64) (Transaction, error) {
	if err := validateConfig(cfg); err != nil {
		return Transaction{}, err
	}
	fee, err := policy.ParcelFee(size)
	if err != nil {
		return Transaction{}, err
	}
	total, err := addAmount(Amount(fee), gift)
	if err != nil {
		return Transaction{}, err
	}
	tx := Transaction{Version: ProtocolVersion, ChainID: cfg.ChainID, GenesisID: GenesisID(cfg), Kind: PrivateDelivery, To: to, Amount: total, Nonce: nonce, ContractID: commitment, DeliveryBytes: size}
	err = tx.Sign(w)
	return tx, err
}

func (tx *Transaction) Sign(w *wallet.Wallet) error {
	if w == nil {
		return errors.New("nil signing wallet")
	}
	tx.PublicKey = w.PublicKey()
	if err := tx.validateShape(tx.ChainID); err != nil {
		return err
	}
	tx.Signature = w.Sign(tx.signingBytes())
	return nil
}

func (tx Transaction) Sender() string {
	return wallet.AddressFromPublicKey(ed25519.PublicKey(tx.PublicKey))
}

// Verify requires the complete genesis configuration. ChainID alone is only a
// human-readable label; another genesis may deliberately reuse that label.
func (tx Transaction) Verify(cfg Config) error {
	if err := validateConfig(cfg); err != nil {
		return err
	}
	if err := tx.validateShape(cfg.ChainID); err != nil {
		return err
	}
	if tx.Kind == StoragePayment && cfg.StorageChoice() != (tx.StorageTerm != 0) {
		return errors.New("storage terms do not match genesis")
	}
	if tx.GenesisID != GenesisID(cfg) {
		return errors.New("transaction belongs to a different genesis")
	}
	if len(tx.Signature) != ed25519.SignatureSize || !ed25519.Verify(tx.PublicKey, tx.signingBytes(), tx.Signature) {
		return errors.New("invalid transaction signature")
	}
	return nil
}

func (tx Transaction) ID() string {
	h := sha256.New()
	h.Write(tx.signingBytes())
	h.Write(tx.Signature)
	return hex.EncodeToString(h.Sum(nil))
}

func (tx Transaction) validateShape(chainID string) error {
	if tx.Version != ProtocolVersion || !validChainID(chainID) || tx.ChainID != chainID || !validHash(tx.GenesisID) {
		return errors.New("invalid transaction version or chain domain")
	}
	if len(tx.PublicKey) != ed25519.PublicKeySize || (tx.Amount == 0 && tx.Kind != PriceVote) || tx.Amount > MaxSupply || tx.Nonce == 0 {
		return errors.New("invalid transaction key, amount or nonce")
	}
	if tx.StorageTerm != 0 || tx.StorageBytes != 0 {
		if tx.Kind != StoragePayment || (tx.StorageTerm != monthlyTerm && tx.StorageTerm != permanentTerm) || tx.StorageBytes > policy.MaxUploadBytes {
			return errors.New("unexpected storage terms")
		}
	}
	if tx.Kind != PriceVote && (tx.VotePrice != 0 || tx.VoteWindow != 0) {
		return errors.New("unexpected governance fields")
	}
	switch tx.Kind {
	case PriceVote:
		if tx.Amount != 0 || tx.To != "" || tx.ContractID != "" || tx.DeliveryBytes != 0 || len(tx.Hosts) != 0 || tx.VoteWindow == 0 || tx.VotePrice == 0 || tx.VotePrice > maxStorageRate {
			return errors.New("invalid storage-price vote fields")
		}
	case Transfer:
		if !wallet.ValidateAddress(tx.To) || tx.ContractID != "" || len(tx.Hosts) != 0 || tx.DeliveryBytes != 0 {
			return errors.New("invalid transfer fields")
		}
	case StoragePayment:
		if tx.To != "" || !validHash(tx.ContractID) || tx.DeliveryBytes != 0 {
			return errors.New("invalid storage payment fields")
		}
		if err := validateWeights(tx.Hosts, false); err != nil {
			return err
		}
	case PrivateDelivery:
		fee, err := policy.ParcelFee(tx.DeliveryBytes)
		if err != nil || tx.Amount < Amount(fee) || !wallet.ValidateAddress(tx.To) || !validHash(tx.ContractID) || len(tx.Hosts) != 0 {
			return errors.New("invalid or underpaid private delivery")
		}
	default:
		return errors.New("unsupported transaction kind")
	}
	return nil
}

func validateWeights(weights []HostWeight, allowEmpty bool) error {
	if len(weights) > MaxHostWeights || (!allowEmpty && len(weights) == 0) {
		return errors.New("invalid host count")
	}
	last := ""
	for _, w := range weights {
		if !wallet.ValidateAddress(w.Address) || w.Bytes == 0 || w.Bytes > 1<<60 || w.Address <= last {
			return errors.New("host weights must be positive, bounded, unique and address-sorted")
		}
		last = w.Address
	}
	return nil
}

// A binary, length-prefixed signing format avoids dependence on JSON map order,
// optional-field serialization, whitespace, and architecture-specific integers.
func (tx Transaction) signingBytes() []byte {
	w := newCanonical("IBR/v6/transaction")
	w.u8(tx.Version)
	w.str(tx.ChainID)
	w.str(tx.GenesisID)
	w.str(tx.Kind)
	w.blob(tx.PublicKey)
	w.str(tx.To)
	w.u64(uint64(tx.Amount))
	w.u64(tx.Nonce)
	w.str(tx.ContractID)
	w.u64(tx.DeliveryBytes)
	w.weights(tx.Hosts)
	w.u64(uint64(tx.VotePrice))
	w.u64(tx.VoteWindow)
	if tx.StorageTerm != 0 {
		w.str("storage-terms/v2")
		w.u8(tx.StorageTerm)
		w.u64(tx.StorageBytes)
	}
	return w.Bytes()
}

type canonical struct{ bytes.Buffer }

func newCanonical(domain string) *canonical { w := &canonical{}; w.str(domain); return w }
func (w *canonical) u8(v uint8)             { w.WriteByte(v) }
func (w *canonical) u64(v uint64)           { var b [8]byte; binary.BigEndian.PutUint64(b[:], v); w.Write(b[:]) }
func (w *canonical) str(v string)           { w.blob([]byte(v)) }
func (w *canonical) blob(v []byte)          { w.u64(uint64(len(v))); w.Write(v) }
func (w *canonical) weights(v []HostWeight) {
	w.u64(uint64(len(v)))
	for _, x := range v {
		w.str(x.Address)
		w.u64(x.Bytes)
	}
}

func validHash(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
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

func cloneTransaction(tx Transaction) Transaction {
	tx.PublicKey = append([]byte(nil), tx.PublicKey...)
	tx.Signature = append([]byte(nil), tx.Signature...)
	tx.Hosts = append([]HostWeight(nil), tx.Hosts...)
	return tx
}

func transactionError(index int, err error) error {
	return fmt.Errorf("transaction %d: %w", index, err)
}
