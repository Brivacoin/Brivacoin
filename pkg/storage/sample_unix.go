//go:build linux || darwin

package storage

import (
	"os"
	"syscall"
)

func allocatedFile(f *os.File, n int64) bool {
	var st syscall.Stat_t
	return syscall.Fstat(int(f.Fd()), &st) == nil && st.Blocks >= (n+511)/512 && st.Nlink > 0
}
