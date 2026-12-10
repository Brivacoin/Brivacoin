package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"strings"

	"brivacoin.local/ibr/internal/localfs"
)

// Zero-valued references belong to legacy or manual writes. A lease can never
// claim such bytes by re-uploading them. The common single-lease case fits in
// the slot record, so committing its payload and provenance is atomic.
const (
	leaseSingle = 1
	leaseSet = 2
	maxLeaseRefs = 8192
)

var ErrUnattributedReplica = errors.New("stored replica has no verifiable lease attribution")

type leaseReferences struct {
	kind byte
	key [32]byte
}

func singleLease(id string) leaseReferences {
	ref := leaseReferences{kind: leaseSingle}
	hex.Decode(ref.key[:], []byte(id))
	return ref
}

func (v *Vault) leaseSetFile(slot, copyIndex int) string {
	return filepath.Join(v.file.Name()+".lease-refs", fmt.Sprintf("%d-%d", slot, copyIndex))
}

func (v *Vault) leaseIDs(e entry) ([]string, error) {
	ref := e.record.leases
	if ref.kind == leaseSingle {
		return []string{hex.EncodeToString(ref.key[:])}, nil
	}
	if ref.kind != leaseSet {
		return nil, ErrUnattributedReplica
	}
	data, err := localfs.Read(v.leaseSetFile(e.slot, e.record.copy), maxLeaseRefs*65)
	if err != nil || sha256.Sum256(data) != ref.key {
		return nil, fmt.Errorf("%w: invalid vault lease set", ErrCorrupt)
	}
	ids := strings.Split(string(data), "\n")
	for i, id := range ids {
		if !ValidHash(id) || (i > 0 && ids[i-1] >= id) {
			return nil, fmt.Errorf("%w: invalid lease reference", ErrCorrupt)
		}
	}
	if len(ids)<2 || len(ids)>maxLeaseRefs {
		return nil, fmt.Errorf("%w: invalid lease reference count", ErrCorrupt)
	}
	return ids, nil
}

func (v *Vault) writeLeaseIDs(e entry, ids []string) (leaseReferences, error) {
	if len(ids) == 1 {
		return singleLease(ids[0]), nil
	}
	if len(ids) > maxLeaseRefs {
		return leaseReferences{}, errors.New("replica lease reference limit reached")
	}
	data := []byte(strings.Join(ids, "\n"))
	ref := leaseReferences{kind: leaseSet, key: sha256.Sum256(data)}
	// Write the inactive copy's lease references before committing the next
	// vault record. At most two bounded files can exist per vault slot.
	path := v.leaseSetFile(e.slot, 1-e.record.copy)
	return ref, localfs.AtomicWrite(path, data)
}

func (v *Vault) setLeaseRefs(e entry, refs leaseReferences) error {
	r := e.record
	if r.generation == math.MaxUint64 {
		return errors.New("vault metadata generation exhausted")
	}
	r.generation++
	r.copy = 1-r.copy
	r.leases = refs
	if err := v.commit(e.slot, r); err != nil {
		return v.disableAfterIOError(err)
	}
	v.records[e.slot] = r
	v.index[hex.EncodeToString(r.hash[:])] = entry{e.slot, r}
	return nil
}

func (v *Vault) addLease(e entry, id string) error {
	if e.record.leases.kind == 0 {
		return nil
	}
	if id == "" { return v.setLeaseRefs(e, leaseReferences{}) }
	ids, err := v.leaseIDs(e)
	if err != nil {
		return err
	}
	pos := sort.SearchStrings(ids, id)
	if pos < len(ids) && ids[pos] == id {
		return nil
	}
	ids = append(ids, "")
	copy(ids[pos+1:], ids[pos:])
	ids[pos] = id
	refs, err := v.writeLeaseIDs(e, ids)
	if err != nil {
		return err
	}
	return v.setLeaseRefs(e, refs)
}

// ReleaseLease removes a verified local reference. It frees the vault slot
// only when that was the final known owner. Authorization is the caller's job.
func (v *Vault) ReleaseLease(hash, leaseID string) error {
	if !ValidHash(hash) || !ValidHash(leaseID) {
		return errors.New("invalid storage hash or lease")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.file == nil {
		return ErrClosed
	}
	e, ok := v.index[hash]
	if !ok {
		return nil
	}
	ids, err := v.leaseIDs(e)
	if err != nil {
		return err
	}
	pos := sort.SearchStrings(ids, leaseID)
	if pos == len(ids) || ids[pos] != leaseID {
		return nil
	}
	if len(ids) == 1 {
		return v.deleteLocked(hash, e)
	}
	refs, err := v.writeLeaseIDs(e, append(ids[:pos], ids[pos+1:]...))
	if err != nil {
		return err
	}
	return v.setLeaseRefs(e, refs)
}
