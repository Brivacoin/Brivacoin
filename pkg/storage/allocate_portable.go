//go:build !linux

package storage

import (
	"context"
	"os"
)

func allocate(ctx context.Context, f *os.File, size int64) error {
	return allocateDense(ctx, f, size)
}

func allocateFrom(ctx context.Context, f *os.File, from, to int64) error {
	return allocateFromDense(ctx, f, from, to)
}
