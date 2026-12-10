//go:build !windows

package localfs

import (
	"golang.org/x/sys/unix"
	"os"
)

// LockFile acquires a nonblocking process lock until the caller closes f.
func LockFile(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }
