// Package storage provides a bounded, content-addressed ciphertext container.
// A Vault is a file format and API boundary, not an operating-system sandbox.
// The host can read ciphertext; only client-side encryption protects plaintext.
package storage

import (
	"brivacoin.local/ibr/internal/localfs"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
)

const (
	// ShardSize is 4 MiB, not decimal MB. The final shard may be shorter.
	ShardSize            = 4 * 1024 * 1024
	HeaderSize           = 4096
	metadataSize         = 128
	slotSize             = 2*metadataSize + ShardSize
	MaxCapacity   int64  = 16_000_000_000_000
	MinCapacity   int64  = HeaderSize + slotSize
	formatVersion uint32 = 2
)

var (
	ErrClosed   = errors.New("vault is closed")
	ErrFull     = errors.New("vault has no free shard slots")
	ErrNotFound = errors.New("shard not found")
	ErrCorrupt  = errors.New("vault integrity check failed")
)

// Stats distinguishes physical allocation from payload capacity. Each occupied
// slot reserves 4 MiB even if the ciphertext is shorter; Used counts actual bytes.
type Stats struct {
	Capacity          int64 `json:"capacity"`
	Usable            int64 `json:"usable"`
	Used              int64 `json:"used"`
	Shards            int   `json:"shards"`
	Occupied          int64 `json:"occupied"`
	RecoveredMetadata int   `json:"recoveredMetadata"`
}

type record struct {
	generation uint64
	active     bool
	length     uint32
	hash       [32]byte
	copy       int
	leases     leaseReferences
}

type entry struct {
	slot   int
	record record
}

// Vault serializes local readers/writers and holds an OS-level exclusive file
// lock to prevent competing node processes from corrupting the same container.
type Vault struct {
	mu        sync.RWMutex
	file      *os.File
	capacity  int64
	records   []record
	index     map[string]entry
	free      []int
	used      int64
	recovered int
}

// Create reserves exactly capacity bytes. Creation is exclusive and never
// replaces an existing file. No sparse-success fallback is used.
func Create(path string, capacity int64) (*Vault, error) {
	return CreateContext(context.Background(), path, capacity)
}

// CreateContext permits cancellation of the portable dense-allocation fallback.
// Native filesystem preallocation may itself be a blocking system call.
func CreateContext(ctx context.Context, path string, capacity int64) (_ *Vault, err error) {
	if capacity < MinCapacity || capacity > MaxCapacity {
		return nil, fmt.Errorf("vault capacity must be between %d and %d bytes", MinCapacity, MaxCapacity)
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	limit, err := AllocationLimit(filepath.Dir(path), 0)
	if err != nil {
		return nil, fmt.Errorf("read volume capacity: %w", err)
	}
	if capacity > limit {
		return nil, fmt.Errorf("allocation exceeds the volume limit of %d GB", limit/1_000_000_000)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = f.Close()
			_ = os.Remove(path)
		}
	}()
	if err = localfs.LockFile(f); err != nil {
		return nil, fmt.Errorf("lock vault: %w", err)
	}
	if err = allocate(ctx, f, capacity); err != nil {
		return nil, fmt.Errorf("reserve vault space: %w", err)
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	header := capacityHeader(capacity)
	if err = writeAtFull(f, header, 0); err != nil {
		return nil, err
	}
	if err = f.Sync(); err != nil {
		return nil, err
	}
	v := newVault(f, capacity)
	for i := len(v.records) - 1; i >= 0; i-- {
		v.free = append(v.free, i)
	}
	committed = true
	return v, nil
}

func newVault(f *os.File, capacity int64) *Vault {
	n := int((capacity - HeaderSize) / slotSize)
	return &Vault{file: f, capacity: capacity, records: make([]record, n), index: make(map[string]entry), free: make([]int, 0, n)}
}

// Open reconstructs an in-memory index from two checksummed metadata copies per
// slot. A torn new metadata record leaves the prior valid generation readable.
// Payload hashes are verified on every Get, not trusted from disk metadata.
func Open(path string) (_ *Vault, err error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, errors.New("vault must be a regular non-symlink file")
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
		}
	}()
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !after.Mode().IsRegular() || !os.SameFile(before, after) {
		return nil, errors.New("vault changed while opening")
	}
	if err = localfs.LockFile(f); err != nil {
		return nil, fmt.Errorf("lock vault: %w", err)
	}
	if err = recoverResize(f); err != nil {
		return nil, err
	}
	after, err = f.Stat()
	if err != nil {
		return nil, err
	}
	if after.Size() < MinCapacity || after.Size() > MaxCapacity {
		return nil, ErrCorrupt
	}
	header := make([]byte, HeaderSize)
	if _, err = f.ReadAt(header, 0); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(header[:HeaderSize-32])
	if string(header[:8]) != "IBRVLT02" || binary.BigEndian.Uint32(header[8:12]) != formatVersion ||
		binary.BigEndian.Uint64(header[16:24]) != uint64(after.Size()) || binary.BigEndian.Uint64(header[24:32]) != slotSize ||
		!bytes.Equal(sum[:], header[HeaderSize-32:]) {
		return nil, ErrCorrupt
	}
	v := newVault(f, after.Size())
	buf := make([]byte, 2*metadataSize)
	for i := range v.records {
		if _, err = f.ReadAt(buf, slotOffset(i)); err != nil {
			return nil, err
		}
		a, validA := decodeRecord(buf[:metadataSize])
		b, validB := decodeRecord(buf[metadataSize:])
		a.copy = 0
		b.copy = 1
		if !validA && !validB {
			return nil, fmt.Errorf("%w: slot metadata", ErrCorrupt)
		}
		if !validA || !validB {
			v.recovered++
		}
		r := a
		if !validA || (validB && b.generation > a.generation) {
			r = b
		}
		if validA && validB && a.generation == b.generation && a.generation != 0 {
			return nil, fmt.Errorf("%w: duplicate metadata generation", ErrCorrupt)
		}
		v.records[i] = r
		if r.active {
			h := hex.EncodeToString(r.hash[:])
			if _, exists := v.index[h]; exists {
				return nil, fmt.Errorf("%w: duplicate shard", ErrCorrupt)
			}
			v.index[h] = entry{i, r}
			v.used += int64(r.length)
		} else {
			v.free = append(v.free, i)
		}
	}
	ok = true
	return v, nil
}

func slotOffset(i int) int64 { return HeaderSize + int64(i)*slotSize }

func encodeRecord(r record) []byte {
	b := make([]byte, metadataSize)
	copy(b[:8], []byte("IBRSLT02"))
	binary.BigEndian.PutUint64(b[8:16], r.generation)
	if r.active {
		b[16] = 1
	} else {
		b[16] = 2
	}
	binary.BigEndian.PutUint32(b[20:24], r.length)
	copy(b[24:56], r.hash[:])
	b[56] = r.leases.kind
	copy(b[57:89], r.leases.key[:])
	sum := sha256.Sum256(b[:metadataSize-32])
	copy(b[metadataSize-32:], sum[:])
	return b
}

func decodeRecord(b []byte) (record, bool) {
	var r record
	if bytes.Equal(b, make([]byte, metadataSize)) {
		return r, true
	}
	sum := sha256.Sum256(b[:metadataSize-32])
	if string(b[:8]) != "IBRSLT02" || !bytes.Equal(sum[:], b[metadataSize-32:]) {
		return r, false
	}
	r.generation = binary.BigEndian.Uint64(b[8:16])
	r.length = binary.BigEndian.Uint32(b[20:24])
	copy(r.hash[:], b[24:56])
	r.leases.kind = b[56]
	copy(r.leases.key[:], b[57:89])
	if r.leases.kind > leaseSet || (r.leases.kind == 0 && r.leases.key != [32]byte{}) {
		return record{}, false
	}
	if r.generation == 0 {
		return record{}, false
	}
	switch b[16] {
	case 1:
		r.active = true
		if r.length == 0 || r.length > ShardSize {
			return record{}, false
		}
	case 2:
		if r.length != 0 || r.hash != [32]byte{} || r.leases.kind != 0 {
			return record{}, false
		}
	default:
		return record{}, false
	}
	return r, true
}

// ValidHash accepts only the canonical lower-case SHA-256 representation. Hashes
// are lookup keys; they are never interpreted as paths or numeric offsets.
func ValidHash(hash string) bool {
	if len(hash) != 64 {
		return false
	}
	for _, c := range hash {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func (v *Vault) Put(data []byte) (string, error) {
	return v.put(data, "")
}

// PutForLease records the already authorized lease alongside the ciphertext.
func (v *Vault) PutForLease(data []byte, leaseID string) (string, error) {
	if !ValidHash(leaseID) {
		return "", errors.New("invalid storage lease")
	}
	return v.put(data, leaseID)
}

func (v *Vault) put(data []byte, leaseID string) (string, error) {
	if len(data) == 0 || len(data) > ShardSize {
		return "", errors.New("shard must contain 1 through 4 MiB bytes")
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.file == nil {
		return "", ErrClosed
	}
	if e, ok := v.index[hash]; ok {
		if _, err := v.readLocked(e); err != nil {
			return "", err
		}
		if err := v.addLease(e, leaseID); err != nil {
			return "", err
		}
		return hash, nil
	}
	if len(v.free) == 0 {
		return "", ErrFull
	}
	i := v.free[len(v.free)-1]
	old := v.records[i]
	if old.generation == math.MaxUint64 {
		return "", errors.New("vault metadata generation exhausted")
	}
	if err := writeAtFull(v.file, data, slotOffset(i)+2*metadataSize); err != nil {
		return "", v.disableAfterIOError(err)
	}
	// Data is durable before a metadata generation can make it visible.
	if err := v.file.Sync(); err != nil {
		return "", v.disableAfterIOError(err)
	}
	r := record{generation: old.generation + 1, active: true, length: uint32(len(data)), hash: sum, copy: 1 - old.copy}
	if leaseID != "" {
		r.leases = singleLease(leaseID)
	}
	if err := v.commit(i, r); err != nil {
		return "", v.disableAfterIOError(err)
	}
	v.free = v.free[:len(v.free)-1]
	v.records[i] = r
	v.index[hash] = entry{i, r}
	v.used += int64(len(data))
	return hash, nil
}

func (v *Vault) commit(i int, r record) error {
	if err := writeAtFull(v.file, encodeRecord(r), slotOffset(i)+int64(r.copy*metadataSize)); err != nil {
		return err
	}
	return v.file.Sync()
}

// An I/O failure can leave a durable commit whose acknowledgement failed.
// Stop further mutation until Open rebuilds the authoritative on-disk index.
// This prevents a supposedly free slot from overwriting uncertain live data.
func (v *Vault) disableAfterIOError(err error) error {
	if v.file != nil {
		_ = v.file.Close()
		v.file = nil
	}
	return err
}

func writeAtFull(f *os.File, b []byte, off int64) error {
	n, err := f.WriteAt(b, off)
	if err != nil {
		return err
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return nil
}

func (v *Vault) readLocked(e entry) ([]byte, error) {
	data := make([]byte, int(e.record.length))
	if _, err := v.file.ReadAt(data, slotOffset(e.slot)+2*metadataSize); err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(data); sum != e.record.hash {
		return nil, fmt.Errorf("%w: shard payload", ErrCorrupt)
	}
	return data, nil
}

func (v *Vault) Get(hash string) ([]byte, error) {
	if !ValidHash(hash) {
		return nil, errors.New("invalid shard hash")
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.file == nil {
		return nil, ErrClosed
	}
	e, ok := v.index[hash]
	if !ok {
		return nil, ErrNotFound
	}
	return v.readLocked(e)
}

func (v *Vault) Has(hash string) bool {
	if !ValidHash(hash) {
		return false
	}
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.file == nil {
		return false
	}
	_, ok := v.index[hash]
	return ok
}

// Delete releases a slot for reuse. It does not securely erase ciphertext and
// must never be exposed to unauthenticated remote peers.
func (v *Vault) Delete(hash string) error {
	if !ValidHash(hash) {
		return errors.New("invalid shard hash")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.file == nil {
		return ErrClosed
	}
	e, ok := v.index[hash]
	if !ok {
		return ErrNotFound
	}
	return v.deleteLocked(hash, e)
}

func (v *Vault) deleteLocked(hash string, e entry) error {
	if e.record.generation == math.MaxUint64 {
		return errors.New("vault metadata generation exhausted")
	}
	r := record{generation: e.record.generation + 1, copy: 1 - e.record.copy}
	if err := v.commit(e.slot, r); err != nil {
		return v.disableAfterIOError(err)
	}
	v.used -= int64(e.record.length)
	delete(v.index, hash)
	v.records[e.slot] = r
	v.free = append(v.free, e.slot)
	return nil
}

func (v *Vault) Stats() Stats {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return Stats{Capacity: v.capacity, Usable: int64(len(v.records)) * ShardSize, Used: v.used, Shards: len(v.index), Occupied: int64(len(v.index)) * ShardSize, RecoveredMetadata: v.recovered}
}

func (v *Vault) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.file == nil {
		return nil
	}
	f := v.file
	v.file = nil
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
