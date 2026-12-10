package storage

import "slices"

// HasLease distinguishes a reference belonging to this lease from an unrelated
// copy of identical ciphertext or an untracked legacy write.
func (v *Vault) HasLease(hash, id string) bool {
	if !ValidHash(hash) || !ValidHash(id) {
		return false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.file == nil {
		return false
	}
	e, ok := v.index[hash]
	if !ok {
		return false
	}
	ids, err := v.leaseIDs(e)
	return err == nil && slices.Contains(ids, id)
}
