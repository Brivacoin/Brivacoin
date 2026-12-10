package ledger

import (
	"errors"
	"math"

	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

// DualEconomyVersion preserves the public testing network's short confirmation
// slots. Only new genesis profiles opt into per-document storage contracts.
const DualEconomyVersion = policy.DualEconomyVersion
const (
	monthlyTerm         uint8  = 1
	permanentTerm       uint8  = 2
	permanentMultiplier Amount = 10
)

func (c Config) StorageChoice() bool { return c.EconomyVersion == DualEconomyVersion || c.HourlyPayouts() }

func (c Config) AcceptsTerm(untilDeleted bool) bool {
	return c.StorageChoice() || c.OneTimeStorage() == untilDeleted
}

func (c Config) LeaseEndForTerm(start uint64, untilDeleted bool) uint64 {
	if untilDeleted {
		return math.MaxUint64
	}
	return start + policy.MonthlyLeaseSlots(c.ChainID)
}

// Charge ten monthly quotes once, including integer rounding, so even a
// one-atom monthly document has a distinct one-time quote.
func termQuote(size uint64, monthlyRate Amount, permanent bool) (Amount, error) {
	price, err := storageQuote(size, monthlyRate)
	if err != nil || !permanent {
		return price, err
	}
	if price > MaxSupply/permanentMultiplier {
		return 0, errors.New("storage price exceeds IBR supply")
	}
	return price * permanentMultiplier, nil
}

func (l *Ledger) StoragePriceForTerm(size uint64, untilDeleted bool) (Amount, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if !l.cfg.AcceptsTerm(untilDeleted) {
		return 0, errors.New("storage term unavailable on this network")
	}
	return termQuote(size, l.state.governance.rate(), l.cfg.StorageChoice() && untilDeleted)
}

func (tx Transaction) MatchesStorageTerms(cfg Config, size uint64, untilDeleted bool) bool {
	if tx.Kind != StoragePayment || !cfg.AcceptsTerm(untilDeleted) {
		return false
	}
	if !cfg.StorageChoice() {
		return tx.StorageTerm == 0 && tx.StorageBytes == 0
	}
	term := monthlyTerm
	if untilDeleted {
		term = permanentTerm
	}
	return tx.StorageTerm == term && tx.StorageBytes == size
}

func NewStoragePaymentForTerm(cfg Config, w *wallet.Wallet, amount Amount, nonce uint64, contractID string, hosts []HostWeight, size uint64, untilDeleted bool) (Transaction, error) {
	if !cfg.AcceptsTerm(untilDeleted) || size > policy.MaxUploadBytes {
		return Transaction{}, errors.New("invalid storage term or size")
	}
	if !cfg.StorageChoice() {
		return NewStoragePayment(cfg, w, amount, nonce, contractID, hosts)
	}
	term := monthlyTerm
	if untilDeleted {
		term = permanentTerm
	}
	return newStoragePayment(cfg, w, amount, nonce, contractID, hosts, size, term)
}

func (tx Transaction) checkStorageRate(rate Amount) error {
	if tx.StorageTerm == 0 {
		return nil
	}
	expected, err := termQuote(tx.StorageBytes, rate, tx.StorageTerm == permanentTerm)
	if err != nil || tx.Amount != expected {
		return errors.New(StoragePriceChanged)
	}
	return nil
}

// The vote may close at this exact block. Skip a stale queued payment, never
// re-sign it or let it block unrelated settlements.
func (l *Ledger) CheckStorageRateForSlot(tx Transaction, slot uint64) error {
	if tx.StorageTerm == 0 {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	governance := l.state.governance.clone()
	governance.advance(schedule(l.cfg), slot, l.blocks)
	return tx.checkStorageRate(governance.rate())
}
func (tx Transaction) PermanentStorage() bool { return tx.StorageTerm == permanentTerm }
