//go:build windows

package localfs

import (
	"golang.org/x/sys/windows"
	"os"
)

// LockFile acquires a nonblocking process lock until the caller closes f.
func LockFile(f *os.File) error {
	var overlap windows.Overlapped
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &overlap)
}
