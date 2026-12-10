//go:build !windows && !darwin && !linux

package storage

import "errors"

func volumeBytes(path string) (uint64, uint64, error) {
	return 0, 0, errors.New("cannot measure the storage volume on this platform")
}
