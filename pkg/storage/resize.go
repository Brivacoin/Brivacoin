package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"brivacoin.local/ibr/internal/localfs"
)

func capacityHeader(capacity int64) []byte {
	header := make([]byte, HeaderSize)
	copy(header, "IBRVLT02")
	binary.BigEndian.PutUint32(header[8:12], formatVersion)
	binary.BigEndian.PutUint64(header[16:24], uint64(capacity))
	binary.BigEndian.PutUint64(header[24:32], uint64(slotSize))
	sum := sha256.Sum256(header[:HeaderSize-32])
	copy(header[HeaderSize-32:], sum[:])
	return header
}

type relocation struct{ from, to int }
type resizePlan struct {
	before, after int64
	moves         []relocation
}

func slotsFor(capacity int64) int { return int((capacity - HeaderSize) / slotSize) }

func (p resizePlan) marshal() []byte {
	raw := make([]byte, 24+8*len(p.moves)+sha256.Size)
	copy(raw, "IBRSIZ01")
	binary.BigEndian.PutUint64(raw[8:16], uint64(p.before))
	binary.BigEndian.PutUint64(raw[16:24], uint64(p.after))
	for i, m := range p.moves {
		pos := 24 + 8*i
		binary.BigEndian.PutUint32(raw[pos:], uint32(m.from))
		binary.BigEndian.PutUint32(raw[pos+4:], uint32(m.to))
	}
	sum := sha256.Sum256(raw[:len(raw)-sha256.Size])
	copy(raw[len(raw)-sha256.Size:], sum[:])
	return raw
}
func parseResize(raw []byte) (resizePlan, error) {
	var p resizePlan
	if len(raw) < 56 || (len(raw)-56)%8 != 0 || string(raw[:8]) != "IBRSIZ01" {
		return p, ErrCorrupt
	}
	sum := sha256.Sum256(raw[:len(raw)-32])
	if !bytes.Equal(sum[:], raw[len(raw)-32:]) {
		return p, ErrCorrupt
	}
	p.before = int64(binary.BigEndian.Uint64(raw[8:16]))
	p.after = int64(binary.BigEndian.Uint64(raw[16:24]))
	if p.before < MinCapacity || p.after < MinCapacity || p.before > MaxCapacity || p.after > MaxCapacity || p.before == p.after {
		return p, ErrCorrupt
	}
	limit := slotsFor(p.after)
	oldLimit := slotsFor(p.before)
	lastFrom, lastTo := -1, -1
	for pos := 24; pos < len(raw)-32; pos += 8 {
		m := relocation{int(binary.BigEndian.Uint32(raw[pos:])), int(binary.BigEndian.Uint32(raw[pos+4:]))}
		if m.from < limit || m.from >= oldLimit || m.to < 0 || m.to >= limit || m.from <= lastFrom || m.to <= lastTo {
			return p, ErrCorrupt
		}
		lastFrom, lastTo = m.from, m.to
		p.moves = append(p.moves, m)
	}
	return p, nil
}

func (p resizePlan) shrink(f *os.File) error {
	// Sources live in the tail until ALL relocated data and both metadata copies
	// are durable. Repeating the entire copy after a crash is therefore safe.
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Size() != p.before && st.Size() != p.after {
		return ErrCorrupt
	}
	if st.Size() == p.before {
		buf := make([]byte, slotSize)
		for _, move := range p.moves {
			if _, err := f.ReadAt(buf, slotOffset(move.from)); err != nil {
				return err
			}
			a, okA := decodeRecord(buf[:metadataSize])
			b, okB := decodeRecord(buf[metadataSize : 2*metadataSize])
			r := a
			if !okA || (okB && b.generation > a.generation) {
				r = b
			}
			if (!okA && !okB) || !r.active || sha256.Sum256(buf[2*metadataSize:2*metadataSize+int(r.length)]) != r.hash {
				return ErrCorrupt
			}
			// Multi-lease manifests are keyed by physical slot and metadata copy.
			shadow := Vault{file: f}
			for copyIndex, rec := range []record{a, b} {
				if rec.leases.kind != leaseSet {
					continue
				}
				payload, e := localfs.Read(shadow.leaseSetFile(move.from, copyIndex), maxLeaseRefs*65)
				if e != nil || sha256.Sum256(payload) != rec.leases.key {
					// The inactive metadata copy can reference an already replaced manifest.
					if rec.generation == r.generation {
						return ErrCorrupt
					}
					continue
				}
				if e := localfs.AtomicWrite(shadow.leaseSetFile(move.to, copyIndex), payload); e != nil {
					return e
				}
			}
			if err := writeAtFull(f, buf, slotOffset(move.to)); err != nil {
				return err
			}
		}
		if err := f.Sync(); err != nil {
			return err
		}
		if err := f.Truncate(p.after); err != nil {
			return err
		}
	}
	if err := writeAtFull(f, capacityHeader(p.after), 0); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	shadow := Vault{file: f}
	for _, move := range p.moves {
		for i := 0; i < 2; i++ {
			if e := os.Remove(shadow.leaseSetFile(move.from, i)); e != nil && !os.IsNotExist(e) {
				return e
			}
		}
	}
	return nil
}

func recoverResize(f *os.File) error {
	marker := f.Name() + ".resize"
	raw, err := localfs.Read(marker, 56+8*(MaxCapacity/slotSize))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	p, err := parseResize(raw)
	if err != nil {
		return err
	}
	if p.after < p.before {
		err = p.shrink(f)
	} else {
		// Until the new header is synced no new slots were visible to callers.
		// An interrupted or failed reservation rolls back to the known safe size.
		st, e := f.Stat()
		if e != nil {
			return e
		}
		if st.Size() < p.before || st.Size() > p.after {
			return ErrCorrupt
		}
		header := make([]byte, HeaderSize)
		if _, e = f.ReadAt(header, 0); e != nil {
			return e
		}
		if st.Size() != p.after || !bytes.Equal(header, capacityHeader(p.after)) {
			if e = f.Truncate(p.before); e != nil {
				return e
			}
			if e = writeAtFull(f, capacityHeader(p.before), 0); e != nil {
				return e
			}
		}
		err = f.Sync()
	}
	if err != nil {
		return err
	}
	return os.Remove(marker)
}

// Resize preserves every active payload and its lease references. All live
// P2P readers, writers, admission probes and deletions use this vault's lock.
func (v *Vault) Resize(ctx context.Context, capacity int64) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.file == nil {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if capacity < MinCapacity || capacity > MaxCapacity {
		return errors.New("invalid storage allocation")
	}
	if capacity == v.capacity {
		return nil
	}
	f := v.file
	if capacity > v.capacity {
		limit, err := AllocationLimit(filepath.Dir(f.Name()), v.capacity)
		if err != nil {
			return err
		}
		if capacity > limit {
			return errors.New("allocation exceeds the volume limit or available disk space")
		}
	}
	count := slotsFor(capacity)
	if count < len(v.index) {
		return fmt.Errorf("network data already occupies %d slots; reduce only unused space", len(v.index))
	}
	plan := resizePlan{before: v.capacity, after: capacity}
	if count < len(v.records) {
		next := 0
		for i := count; i < len(v.records); i++ {
			if !v.records[i].active {
				continue
			}
			for next < count && v.records[next].active {
				next++
			}
			if next >= count {
				return ErrCorrupt
			}
			plan.moves = append(plan.moves, relocation{i, next})
			next++
		}
	}
	marker := f.Name() + ".resize"
	if err := localfs.AtomicWrite(marker, plan.marshal()); err != nil {
		return err
	}
	if capacity < v.capacity {
		if err := plan.shrink(f); err != nil {
			return v.disableAfterIOError(err)
		}
	} else {
		if err := allocateFrom(ctx, f, v.capacity, capacity); err != nil {
			if e := recoverResize(f); e != nil {
				return v.disableAfterIOError(errors.Join(err, e))
			}
			return err
		}
		// The old unused partial slot may contain stale bytes from a prior shrink.
		if count > len(v.records) {
			if err := writeAtFull(f, make([]byte, 2*metadataSize), slotOffset(len(v.records))); err != nil {
				return v.disableAfterIOError(err)
			}
		}
		if err := writeAtFull(f, capacityHeader(capacity), 0); err != nil {
			return v.disableAfterIOError(err)
		}
		if err := f.Sync(); err != nil {
			return v.disableAfterIOError(err)
		}
	}
	if err := os.Remove(marker); err != nil {
		return v.disableAfterIOError(err)
	}
	for _, m := range plan.moves {
		r := v.records[m.from]
		v.records[m.to] = r
		v.index[fmt.Sprintf("%x", r.hash[:])] = entry{m.to, r}
	}
	if count > len(v.records) {
		v.records = append(v.records, make([]record, count-len(v.records))...)
	} else {
		v.records = v.records[:count]
	}
	v.free = v.free[:0]
	for i := len(v.records) - 1; i >= 0; i-- {
		if !v.records[i].active {
			v.free = append(v.free, i)
		}
	}
	v.capacity = capacity
	return nil
}
