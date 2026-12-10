package storage

import (
	"crypto/sha256"
	"encoding/binary"
	"os"
)

// SampleReservation checks the open container against its path and physical
// allocation. Four disjoint regions are read while the vault is locked. Only
// an opaque challenge-bound digest is exposed, never the actual disk pages.
// This local readiness check cannot attest an untrusted machine's hardware.
func (v *Vault) SampleReservation(challenge [32]byte) (uint64, []byte) {
	if v == nil {
		return 0, nil
	}
	n := v.ReservedBytes()
	if n < uint64(MinCapacity) {
		return 0, nil
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.file == nil || uint64(v.capacity) != n || !allocatedFile(v.file, v.capacity) {
		return 0, nil
	}
	st, err := v.file.Stat()
	if err != nil || st.Size() != v.capacity {
		return 0, nil
	}
	path, err := os.Stat(v.file.Name())
	if err != nil || !os.SameFile(st, path) {
		return 0, nil
	}
	h := sha256.New()
	h.Write([]byte("IBR/vault/readiness/v1\x00"))
	h.Write(challenge[:])
	var page [4096]byte
	pages := n / uint64(len(page))
	for i := uint64(0); i < 4; i++ {
		start, end := pages*i/4, pages*(i+1)/4
		index := start + binary.BigEndian.Uint64(challenge[i*8:])%(end-start)
		if _, err := v.file.ReadAt(page[:], int64(index)*int64(len(page))); err != nil {
			return 0, nil
		}
		h.Write(page[:])
	}
	return n, h.Sum(nil)
}
