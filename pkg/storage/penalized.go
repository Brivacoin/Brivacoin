package storage

import "sort"

// LeasePieces returns only attributed encrypted records. No catalog paths,
// manual records, plaintext uploads or other owners' references are exposed.
func (v *Vault) LeasePieces(id string, limit int) []string {
	if !ValidHash(id) || limit < 1 {
		return nil
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.file == nil {
		return nil
	}
	var hashes []string
	single := singleLease(id)
	for hash, e := range v.index {
		if e.record.leases.kind == leaseSingle && e.record.leases != single {
			continue
		}
		ids, err := v.leaseIDs(e)
		if err != nil {
			continue
		}
		i := sort.SearchStrings(ids, id)
		if i < len(ids) && ids[i] == id {
			hashes = append(hashes, hash)
			if len(hashes) >= limit {
				break
			}
		}
	}
	return hashes
}
