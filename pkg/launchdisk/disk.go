// Package launchdisk supplies a repeatable, non-personal disk sample for the
// initial validator. A challenge selects one page from each quarter of a
// dedicated file. No user shard, wallet secret or filesystem path is published.
//
// This is an honest-client disk check, not a proof of unique physical space.
// In particular, a modified client can recompute the public pages on demand.
// A separate time receipt must bind the result to a verified beacon round.
// Even a valid receipt cannot establish uninterrupted uptime or reachability.
package launchdisk

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
)

const (
	pageSize        = 4096
	samples         = 4
	pagesPerQuarter = 128
	// Size is the total number of test bytes, independent of the journal
	// and the separately reserved storage vault.
	Size = samples * pagesPerQuarter * pageSize
	name = "launch-sample-v1.bin"
)

func seedFor(genesis string, operator []byte) ([32]byte, error) {
	if len(genesis) == 0 || len(genesis) > 256 || len(operator) != ed25519.PublicKeySize {
		return [32]byte{}, errors.New("invalid launch disk identity")
	}
	h := sha256.New()
	h.Write([]byte("IBR/launch-disk/v1/seed\x00"))
	h.Write([]byte(genesis))
	h.Write(operator)
	return [32]byte(h.Sum(nil)), nil
}

func page(seed [32]byte, index int, dst []byte) {
	var number [4]byte
	binary.BigEndian.PutUint32(number[:], uint32(index))
	x := sha3.NewSHAKE256()
	x.Write(seed[:])
	x.Write(number[:])
	x.Read(dst)
}

func generate(seed [32]byte) []byte {
	data := make([]byte, Size)
	for off := 0; off < Size; off += pageSize {
		page(seed, off/pageSize, data[off:off+pageSize])
	}
	return data
}

// The parent of the private application directory is a trusted local input.
// Never replace, resize or write through an existing file.
func open(dir string, seed [32]byte, create bool) (*os.File, error) {
	if dir == "" {
		return nil, errors.New("missing launch disk directory")
	}
	if create {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, errors.New("invalid launch disk directory")
	}

	path := filepath.Join(dir, name)
	st, err = os.Lstat(path)
	if create && os.IsNotExist(err) {
		if err = install(path, seed); err != nil && !os.IsExist(err) {
			return nil, err
		}
		st, err = os.Lstat(path)
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() != Size {
		return nil, errors.New("invalid launch disk file or size")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil || !os.SameFile(st, opened) || opened.Size() != Size {
		f.Close()
		return nil, errors.New("launch disk changed while opening")
	}
	return f, nil
}

// A link publishes the fully written file only if the final name is unused.
// A concurrent creator can never expose a partial file or replace user data.
func install(path string, seed [32]byte) error {
	parent := filepath.Dir(path)
	f, err := os.CreateTemp(parent, ".launch-sample-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(generate(seed)); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Link(f.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(parent); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func check(f *os.File, seed [32]byte) error {
	var want, got [pageSize]byte
	for off := 0; off < Size; off += pageSize {
		if _, err := f.ReadAt(got[:], int64(off)); err != nil {
			return err
		}
		page(seed, off/pageSize, want[:])
		if got != want {
			return errors.New("launch disk content mismatch")
		}
	}
	return nil
}

// Prepare creates the dataset if absent and verifies all pages on startup.
// A mismatched or damaged file is left untouched.
func Prepare(dir string, genesis string, operator []byte) error {
	seed, err := seedFor(genesis, operator)
	if err != nil {
		return err
	}
	f, err := open(dir, seed, true)
	if err != nil {
		return err
	}
	defer f.Close()
	return check(f, seed)
}

func validChallenge(challenge []byte) bool { return len(challenge) >= 32 && len(challenge) <= 128 }

// Sample reads and verifies the selected pages. Bind its 32-byte result to
// the hourly record before timestamping. The caller verifies the beacon.
func Sample(dir string, genesis string, operator []byte, challenge []byte) ([32]byte, error) {
	seed, err := seedFor(genesis, operator)
	if err != nil {
		return [32]byte{}, err
	}
	if !validChallenge(challenge) {
		return [32]byte{}, errors.New("invalid launch disk challenge")
	}
	f, err := open(dir, seed, true)
	if err != nil {
		return [32]byte{}, err
	}
	defer f.Close()
	return digest(seed, challenge, f)
}

// Expected derives only the challenged pages, without accessing the operator's
// disk. This is deterministic across machines and CPU architectures.
func Expected(genesis string, operator []byte, challenge []byte) ([32]byte, error) {
	seed, err := seedFor(genesis, operator)
	if err != nil {
		return [32]byte{}, err
	}
	if !validChallenge(challenge) {
		return [32]byte{}, errors.New("invalid launch disk challenge")
	}
	return digest(seed, challenge, nil)
}

func selection(seed [32]byte, challenge []byte) [samples]int {
	h := sha256.New()
	h.Write([]byte("IBR/launch-disk/v1/select\x00"))
	h.Write(seed[:])
	h.Write(challenge)
	selector := h.Sum(nil)
	var indices [samples]int
	for i := range indices {
		indices[i] = i*pagesPerQuarter + int(selector[i])%pagesPerQuarter
	}
	return indices
}

func digest(seed [32]byte, challenge []byte, f *os.File) ([32]byte, error) {
	h := sha256.New()
	h.Write([]byte("IBR/launch-disk/v1/response\x00"))
	h.Write(seed[:])
	h.Write(challenge)
	var want, got [pageSize]byte
	for _, index := range selection(seed, challenge) {
		page(seed, index, want[:])
		if f != nil {
			if _, err := f.ReadAt(got[:], int64(index*pageSize)); err != nil {
				return [32]byte{}, err
			}
			if !bytes.Equal(got[:], want[:]) {
				return [32]byte{}, errors.New("launch disk sample mismatch")
			}
			h.Write(got[:])
		} else {
			h.Write(want[:])
		}
	}
	return [32]byte(h.Sum(nil)), nil
}

// Release removes only a complete, recognized test file after finalization.
// It is safe to repeat. All other files, including damaged samples, survive.
func Release(dir string, genesis string, operator []byte) error {
	seed, err := seedFor(genesis, operator)
	if err != nil {
		return err
	}
	f, err := open(dir, seed, false)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if err = check(f, seed); err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	current, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !os.SameFile(st, current) || current.Size() != Size {
		return errors.New("launch disk changed before release")
	}
	return os.Remove(path)
}
