//go:build linux

package storage

import (
	"context"
	"errors"
	"os"
	"syscall"
)

func allocate(ctx context.Context, f *os.File, size int64) error {
	return allocateFrom(ctx, f, 0, size)
}
func allocateFrom(ctx context.Context, f *os.File, from, to int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := syscall.Fallocate(int(f.Fd()), 0, from, to-from)
	if err == nil {
		return f.Sync()
	}
	if !errors.Is(err, syscall.EOPNOTSUPP) && !errors.Is(err, syscall.ENOSYS) && !errors.Is(err, syscall.EINVAL) {
		return err
	}
	return allocateFromDense(ctx, f, from, to)
}
