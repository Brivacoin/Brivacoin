package ledger

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"brivacoin.local/ibr/internal/localfs"
)

// Segments are sealed upon reaching either threshold. A maximum-sized
// individual block can push the final size just beyond the byte threshold.
const (
	segmentBlocks = 128
	segmentBytes  = 1 << 20
	segmentLimit  = segmentBytes + MaxBlockJSONBytes + 4096
)

type segmentRef struct {
	Height uint64 `json:"height"`
	Digest string `json:"sha256"`
}
type archiveHeader struct {
	Prefix segmentRef `json:"prefix"`
	Height uint64     `json:"height"`
	Tip    string     `json:"tip"`
}
type archiveCursor struct {
	path   string
	prefix segmentRef
}
type archiveSegment struct {
	Previous segmentRef `json:"previous"`
	Blocks   []Block    `json:"blocks"`
}

func segmentDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func segmentPath(path string, ref segmentRef) (string, error) {
	decoded, err := hex.DecodeString(ref.Digest)
	if err != nil || len(decoded) != sha256.Size || hex.EncodeToString(decoded) != ref.Digest {
		return "", errors.New("invalid ledger segment reference")
	}
	dir := path + ".segments"
	info, err := os.Lstat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", errors.New("invalid ledger segment directory")
	}
	return filepath.Join(dir, ref.Digest+".json"), nil
}

// Publish only a fully synced segment. A crash before the head rename can
// leave an orphan, which is ignored until an identical retry references it.
func publishSegment(path string, previous segmentRef, blocks []Block) (segmentRef, error) {
	raw, err := json.Marshal(archiveSegment{Previous: previous, Blocks: blocks})
	if err != nil {
		return segmentRef{}, err
	}
	if len(raw) > segmentLimit {
		return segmentRef{}, errors.New("ledger segment exceeds limit")
	}
	ref := segmentRef{Height: previous.Height + uint64(len(blocks)), Digest: segmentDigest(raw)}
	dir := path + ".segments"
	if err = localfs.PrivateDir(dir); err != nil {
		return segmentRef{}, err
	}
	target, err := segmentPath(path, ref)
	if err != nil {
		return segmentRef{}, err
	}
	// Never truncate or replace a file that a committed snapshot might use.
	if existing, e := localfs.Read(target, segmentLimit); e == nil {
		if !bytes.Equal(existing, raw) {
			return segmentRef{}, errors.New("damaged existing ledger segment")
		}
		return ref, nil
	} else if !os.IsNotExist(e) {
		return segmentRef{}, e
	}
	file, err := os.CreateTemp(dir, ".pending-*")
	if err != nil {
		return segmentRef{}, err
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if _, err = file.Write(raw); err != nil {
		return segmentRef{}, err
	}
	if err = file.Sync(); err != nil {
		return segmentRef{}, err
	}
	if err = file.Close(); err != nil {
		return segmentRef{}, err
	}
	if err = os.Link(file.Name(), target); err != nil {
		return segmentRef{}, err
	}
	if d, e := os.Open(dir); e == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return ref, nil
}

// persist runs under the ledger lock. The cached prefix belongs to one
// absolute destination. Explicit Save also verifies any existing immutable
// files and can materialize an independent copy at a different location.
func (l *Ledger) persist(path string, blocks []Block, incremental bool) error {
	disk := diskLedger{Version: ProtocolVersion, Config: l.cfg, Blocks: blocks}
	if !l.cfg.HourlyPayouts() {
		return writeSnapshot(path, disk)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	prefix := segmentRef{}
	if incremental && l.archive.path == abs {
		prefix = l.archive.prefix
		if prefix.Height > 0 {
			name, e := segmentPath(abs, prefix)
			if e != nil {
				return e
			}
			info, e := os.Lstat(name)
			if e != nil {
				return e
			}
			if !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > segmentLimit {
				return errors.New("invalid ledger segment")
			}
		}
	}
	if prefix.Height > uint64(len(blocks)) {
		return errors.New("ledger archive exceeds tip")
	}
	tail := blocks[prefix.Height:]
	for len(tail) > 0 {
		size, n := 0, 0
		for n < len(tail) && n < segmentBlocks && size < segmentBytes {
			raw, e := json.Marshal(tail[n])
			if e != nil {
				return e
			}
			size += len(raw) + 1
			n++
		}
		if n < segmentBlocks && size < segmentBytes {
			break
		}
		prefix, err = publishSegment(abs, prefix, tail[:n])
		if err != nil {
			return err
		}
		tail = tail[n:]
	}
	tip := genesisHash(l.cfg)
	if len(blocks) > 0 {
		tip = blocks[len(blocks)-1].Hash()
	}
	disk.Archive = &archiveHeader{Prefix: prefix, Height: uint64(len(blocks)), Tip: tip}
	disk.Blocks = tail
	if err = writeSnapshot(abs, disk); err != nil {
		return err
	}
	l.archive = archiveCursor{path: abs, prefix: prefix}
	return nil
}

// A directory listing is never authoritative. Follow the committed digest
// backwards, checking strictly decreasing heights, then replay in order with
// the same signature, genesis, timestamp and accounting checks as live blocks.
func (l *Ledger) replayArchived(path string, disk diskLedger, now time.Time) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	h := disk.Archive
	if !l.cfg.HourlyPayouts() || h.Height < h.Prefix.Height || h.Height-h.Prefix.Height != uint64(len(disk.Blocks)) || len(disk.Blocks) >= segmentBlocks {
		return errors.New("invalid hourly archive header")
	}
	ref := h.Prefix
	batches := [][]Block{disk.Blocks}
	for ref.Height > 0 {
		name, e := segmentPath(abs, ref)
		if e != nil {
			return fmt.Errorf("open ledger segment at %d: %w", ref.Height, e)
		}
		raw, e := localfs.Read(name, segmentLimit)
		if e != nil {
			return fmt.Errorf("read ledger segment at %d: %w", ref.Height, e)
		}
		if segmentDigest(raw) != ref.Digest {
			return errors.New("ledger segment checksum mismatch")
		}
		var seg archiveSegment
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if e = decoder.Decode(&seg); e != nil {
			return e
		}
		if decoder.Decode(new(any)) != io.EOF {
			return errors.New("trailing ledger segment data")
		}
		if len(seg.Blocks) == 0 || len(seg.Blocks) > segmentBlocks || seg.Previous.Height >= ref.Height || ref.Height-seg.Previous.Height != uint64(len(seg.Blocks)) || seg.Blocks[len(seg.Blocks)-1].Height != ref.Height {
			return errors.New("broken ledger segment chain")
		}
		batches = append(batches, seg.Blocks)
		ref = seg.Previous
	}
	if ref.Digest != "" {
		return errors.New("incomplete ledger segment chain")
	}
	for i := len(batches) - 1; i >= 0; i-- {
		for j, b := range batches[i] {
			if err := l.ApplyBlock(b, now); err != nil {
				return fmt.Errorf("replay block %d: %w", b.Height, err)
			}
			batches[i][j] = Block{}
		}
		batches[i] = nil
	}
	if l.Height() != h.Height || l.Tip() != h.Tip {
		return errors.New("ledger snapshot does not match archived tip")
	}
	l.archive = archiveCursor{path: abs, prefix: h.Prefix}
	return nil
}
