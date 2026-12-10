package storage

import (
	"context"
	"io"
	"os"
)

// allocateDense deliberately writes every block. Truncate alone can leave a
// sparse file that promises capacity the filesystem has not actually reserved.
func allocateDense(ctx context.Context, f *os.File, size int64) error {
	if err := f.Truncate(size); err != nil {
		return err
	}
	return allocateFromDense(ctx, f, 0, size)
}

func allocateFromDense(ctx context.Context, f *os.File, from, to int64) error {
	zero := make([]byte, 1<<20)
	for from < to {
		if err := ctx.Err(); err != nil {
			return err
		}
		size := min(int64(len(zero)), to-from)
		n, err := f.WriteAt(zero[:size], from)
		if err != nil {
			return err
		}
		if int64(n) != size {
			return io.ErrShortWrite
		}
		from += size
	}
	return f.Sync()
}
