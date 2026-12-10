// Package localfs provides bounded, private local-state writes. Network handlers
// must never accept paths: only the desktop/local command layer calls this package.
package localfs

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// PrivateDir creates an application-owned directory. A symlink at the final
// component is refused. The parent path is a trusted local configuration input.
func PrivateDir(path string) error {
	if err := os.MkdirAll(path, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("state directory must be a real directory")
	}
	return os.Chmod(path, 0700)
}

func Read(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > max {
		return nil, errors.New("invalid or oversized local state file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return nil, errors.New("local state changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errors.New("local state exceeds limit")
	}
	return data, nil
}

// AtomicWrite flushes a private temporary file before replacing the destination.
// Directory fsync is best effort on OSes that do not support it. The caller must
// own the parent directory; this is not an OS privilege boundary.
func AtomicWrite(path string, data []byte) error {
	parent := filepath.Dir(path)
	if err := PrivateDir(parent); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("refusing to replace a non-regular state file")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	f, err := os.CreateTemp(parent, ".shardvault-write-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	defer f.Close()
	if err = f.Chmod(0600); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(name, path); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}
	if dir, e := os.Open(parent); e == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// WriteNew writes only to an exclusive, previously absent file.
func WriteNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		f.Close()
		if !ok {
			os.Remove(path)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}
