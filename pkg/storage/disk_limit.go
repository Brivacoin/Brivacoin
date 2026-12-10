package storage

import (
	"os"
	"path/filepath"
)

// AllocationLimit reports how much this application may reserve on the volume
// containing dir. A running vault already has reserved bytes on that volume.
func AllocationLimit(dir string, reserved int64) (int64, error) {
	path, err := filepath.Abs(dir)
	if err != nil {
		return 0, err
	}
	for {
		_, err = os.Stat(path)
		if err == nil {
			break
		}
		if !os.IsNotExist(err) || filepath.Dir(path) == path {
			return 0, err
		}
		path = filepath.Dir(path)
	}
	total, available, err := volumeBytes(path)
	if err != nil {
		return 0, err
	}
	return allocationLimit(total, available, reserved), nil
}

func allocationLimit(total, available uint64, reserved int64) int64 {
	// Cap before addition so even very large reported filesystems cannot wrap.
	half := min(uint64(MaxCapacity), total/2)
	existing := uint64(max(int64(0), reserved))
	return int64(min(half, min(half, existing)+min(half, available)))
}

// MinimumCapacity is the smallest container that fits all occupied slots.
func (s Stats) MinimumCapacity() int64 { return HeaderSize + int64(s.Shards)*slotSize }

// ReservedBytes reports the open container, not a number from the UI or a
// configuration file. Resizing and close use the same vault lock.
func (v *Vault) ReservedBytes() uint64 {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.file == nil {
		return 0
	}
	info, err := v.file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != v.capacity {
		return 0
	}
	limit, err := AllocationLimit(filepath.Dir(v.file.Name()), v.capacity)
	if err != nil || v.capacity > limit {
		return 0
	}
	return uint64(v.capacity)
}

// AvailableDiskBytes measures the space still available to this user after
// the reserved vault and any earlier local encrypted backups are accounted for.
func AvailableDiskBytes(dir string) (uint64, error) {
	_, available, err := volumeBytes(dir)
	return available, err
}
