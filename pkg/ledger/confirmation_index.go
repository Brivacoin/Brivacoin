package ledger

// confirmationIndex is derived solely from accepted blocks and rebuilt during
// ordinary replay. Entries point into the ledger's own immutable transaction
// slices. Callers only receive detached copies. Access is protected by Ledger.mu.
type confirmationIndex struct {
	transactions map[string]*Transaction
	// A delivery commitment reserves its ID without funding storage.
	// A nonempty value is the first storage payer at that ID.
	contracts map[string]string
	storage   map[string]*Transaction
	// Validation does not enforce global uniqueness of contract IDs. Preserve
	// exact owner lookups for any additional senders without an extra map per ID.
	otherPayers map[contractPayer]struct{}
}

type contractPayer struct {
	id, owner string
}

func (idx *confirmationIndex) add(txs []Transaction) {
	if len(txs) == 0 {
		return
	}
	if idx.transactions == nil {
		idx.transactions = make(map[string]*Transaction)
		idx.contracts = make(map[string]string)
		idx.storage = make(map[string]*Transaction)
	}
	for i := range txs {
		tx := &txs[i]
		idx.transactions[tx.ID()] = tx
		if tx.ContractID == "" {
			continue
		}
		id := tx.ContractID
		first, present := idx.contracts[id]
		if tx.Kind != StoragePayment {
			if !present {
				idx.contracts[id] = ""
			}
			continue
		}
		owner := tx.Sender()
		if first == "" {
			idx.contracts[id] = owner
			idx.storage[id] = tx
		} else if first != owner {
			if idx.otherPayers == nil {
				idx.otherPayers = make(map[contractPayer]struct{})
			}
			idx.otherPayers[contractPayer{id, owner}] = struct{}{}
		}
	}
}

// HasConfirmedContract includes both storage leases and delivery commitments.
func (l *Ledger) HasConfirmedContract(id string) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	_, ok := l.index.contracts[id]
	return ok
}

// StoragePaid reports whether any confirmed storage payment covers this ID.
func (l *Ledger) StoragePaid(id string) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.index.contracts[id] != ""
}

// StoragePaidBy requires a confirmed storage payment by the exact lease owner.
func (l *Ledger) StoragePaidBy(id, owner string) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	first := l.index.contracts[id]
	if first == "" {
		return false
	}
	if first == owner {
		return true
	}
	_, ok := l.index.otherPayers[contractPayer{id, owner}]
	return ok
}

// StoragePayment returns a detached copy of the first certified storage
// transaction. A delivery commitment can never fund a recovered lease.
func (l *Ledger) StoragePayment(id string) (Transaction, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	t, ok := l.index.storage[id]
	if !ok {
		return Transaction{}, false
	}
	return cloneTransaction(*t), true
}

func (l *Ledger) PaidContractCount() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.index.storage)
}
