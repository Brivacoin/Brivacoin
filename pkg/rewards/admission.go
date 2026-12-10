package rewards

import (
	"brivacoin.local/ibr/pkg/ledger"
	"errors"
)

// AuthorizeUpload is a trusted lab decision, not a permissionless storage proof.
// A host may accept only an exact shard from the wallet that signed a live,
// registered lease with a funded reservation, queued transaction or confirmed payment.
// The queue already reserves one next nonce per payer. The fee settles only
// after all committed replicas pass proofs; this is NOT refundable escrow.
func (e *Engine) AuthorizeUpload(owner, host, leaseID, hash string, size uint32) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fatal != nil {
		return e.fatal
	}
	if !e.activeSigner() || e.cfg.Ledger.Banned(owner) || !e.cfg.Ledger.Config().IsLab() {
		return errors.New("automatic admission is laboratory-only")
	}
	// A repair puts the same committed ciphertext from the coordinator wallet.
	// The transient grant is bound to a single paid lease, host, digest and size.
	if g := e.repairGrant; g != nil && owner == e.cfg.Signer.Address() && g.LeaseID == leaseID &&
		g.To.PeerID == host && g.To.Hash == hash && g.To.Size == size && e.currentSlot() < g.EndSlot {
		return nil
	}
	for _, entry := range e.state.Leases {
		l := entry.Lease
		if entry.TrustedBootstrap || l.ID != leaseID || l.Owner() != owner || l.EndSlot <= e.currentSlot() {
			continue
		}
		funded := e.paidContract(l.ID, owner)
		if !funded && e.activeReservation(entry) {
			funded = e.canFund(owner, l.ID, entry.Reservation.Amount)
		}
		if !funded {
			for _, tx := range e.state.Pending {
				if tx.Kind == ledger.StoragePayment && tx.ContractID == l.ID && tx.Sender() == owner && tx.Nonce == e.cfg.Ledger.Nonce(owner)+1 && tx.Amount <= e.cfg.Ledger.Balance(owner) {
					funded = true
					break
				}
			}
		}
		if !funded {
			return errors.New("storage payment not funded")
		}
		for _, a := range entry.assignments() {
			if a.PeerID == host && a.Hash == hash && a.Size == size && a.Address != owner && !e.cfg.Ledger.Banned(a.Address) {
				return nil
			}
		}
	}
	return errors.New("shard not authorized by funded lease")
}

// RecordedBinding allows a replacement revision to retain a previously
// authenticated holder even while that holder is temporarily unreachable.
func (e *Engine) RecordedBinding(lease, peer, address string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, entry := range e.state.Leases {
		if entry.Lease.ID != lease {
			continue
		}
		for _, a := range entry.Lease.Assignments {
			if a.PeerID == peer && a.Address == address {
				return true
			}
		}
	}
	return false
}
