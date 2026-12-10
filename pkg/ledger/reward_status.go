package ledger

// RewardStatus is a scalar read of the certified tip. A payment-only block
// can share its slot with the first valid proof; it cannot close that slot.
func (l *Ledger) RewardStatus() (last uint64, hasBlocks, settled bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.state.LastSlot, l.state.HasBlocks, l.state.ProofSlotSettled
}

func (l *Ledger) RewardDue(slot uint64) bool {
	last, hasBlocks, settled := l.RewardStatus()
	return !hasBlocks || slot > last || slot == last && !settled
}
