//go:build !linux && !darwin && !windows

package storage

import "os"

func allocatedFile(*os.File, int64) bool { return false }
