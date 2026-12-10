package p2p

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"

	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/storage"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// The four-byte length prefix is checked before allocating. Each stream serves
// exactly one request; there is no client-controlled filesystem path or offset.
const maxHeader = 16 * 1024

type request struct {
	Version int    `json:"version"`
	Op      string `json:"op"`
	Hash    string `json:"hash,omitempty"`
	Size    uint32 `json:"size,omitempty"`
	Index   uint32 `json:"index,omitempty"`
	LeaseID string `json:"lease_id,omitempty"`
}
type response struct {
	OK      bool         `json:"ok"`
	Error   string       `json:"error,omitempty"`
	Hash    string       `json:"hash,omitempty"`
	Size    uint32       `json:"size,omitempty"`
	Storage bool         `json:"storage,omitempty"`
	Proof   *proof.Proof `json:"proof,omitempty"`
}

func validHash(hash string) bool {
	if len(hash) != sha256.Size*2 {
		return false
	}
	for _, c := range hash {
		if c < '0' || (c > '9' && c < 'a') || c > 'f' {
			return false
		}
	}
	return true
}
func hashData(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }

func writeFrame(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) == 0 || len(b) > maxHeader {
		return errors.New("frame size out of range")
	}
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(b)))
	if err = writeAll(w, size[:]); err != nil {
		return err
	}
	return writeAll(w, b)
}
func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
func readFrame(r io.Reader, v any) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > maxHeader {
		return errors.New("frame size out of range")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(v); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return errors.New("trailing frame data")
	}
	return nil
}

func (n *Node) admitStream(s network.Stream) (func(), bool) {
	id := s.Conn().RemotePeer()
	n.mu.Lock()
	// Leave room for control and discovery even when both remote seats
	// have filled their data windows. Limit bulk work again after decoding.
	if n.closing || n.inflight[id] >= ParallelShardStreams+2 {
		n.mu.Unlock()
		return nil, false
	}
	select {
	case n.semaphore <- struct{}{}:
	default:
		n.mu.Unlock()
		return nil, false
	}
	n.inflight[id]++
	n.wg.Add(1)
	n.mu.Unlock()
	return func() {
		_ = s.Close()
		<-n.semaphore
		n.mu.Lock()
		n.inflight[id]--
		if n.inflight[id] == 0 {
			delete(n.inflight, id)
		}
		n.mu.Unlock()
		n.wg.Done()
	}, true
}

func (n *Node) handleStream(s network.Stream) {
	n.serveShard(s, false)
}

func (n *Node) serveShard(s network.Stream, filesOnly bool) {
	cleanup, ok := n.admitStream(s)
	if !ok {
		_ = s.Reset()
		return
	}
	defer cleanup()
	id := s.Conn().RemotePeer()
	if err := s.SetDeadline(time.Now().Add(n.ShardTimeout())); err != nil {
		return
	}
	var req request
	if err := readFrame(s, &req); err != nil {
		_ = s.Reset()
		return
	}
	fail := func(code string) { _ = writeFrame(s, response{Error: code}) }
	if req.Version != wireVersion {
		fail("unsupported_version")
		return
	}
	if filesOnly && req.Op != "put" && req.Op != "get" {
		fail("file_data_only")
		return
	}
	if req.Op != "put" && req.LeaseID != "" {
		fail("invalid_request")
		return
	}
	if req.Op == "probe" {
		if req.Hash != "" || req.Size != 0 || req.Index != 0 {
			fail("invalid_request")
			return
		}
		_ = writeFrame(s, response{OK: true, Storage: n.vault != nil})
		return
	}
	if n.vault == nil {
		fail("not_storage_host")
		return
	}
	if !validHash(req.Hash) {
		fail("invalid_hash")
		return
	}
	if req.Op == "put" || req.Op == "get" {
		n.mu.Lock()
		if n.payloads == nil {
			n.payloads = make(map[peer.ID]int)
		}
		total := 0
		for _, count := range n.payloads {
			total += count
		}
		if n.payloads[id] >= ParallelShardStreams || total >= 2*ParallelShardStreams {
			n.mu.Unlock()
			fail("busy")
			return
		}
		n.payloads[id]++
		n.mu.Unlock()
		defer func() {
			n.mu.Lock()
			n.payloads[id]--
			if n.payloads[id] == 0 {
				delete(n.payloads, id)
			}
			n.mu.Unlock()
		}()
	}
	switch req.Op {
	case "put":
		if req.Size == 0 || req.Size > storage.ShardSize || req.Index != 0 {
			fail("invalid_size")
			return
		}
		// A purge and a write for this shard must observe the same admission
		// order. Stream deadlines bound a peer that stalls after acceptance.
		mutation := n.shardLock(req.Hash)
		mutation.Lock()
		defer mutation.Unlock()
		n.mu.Lock()
		allowed, authorize := n.allowed[id], n.uploadAuthorizer
		n.mu.Unlock()
		if authorize != nil {
			// Fail closed: the automatic laboratory path does not inherit the
			// legacy manual allowlist, including a missing/invalid lease ID.
			if !validHash(req.LeaseID) {
				fail("storage_lease_required")
				return
			}
			ctx, cancel := context.WithTimeout(n.ctx, 15*time.Second)
			err := authorize(ctx, id.String(), req.LeaseID, req.Hash, req.Size)
			cancel()
			if err != nil {
				fail("storage_lease_not_authorized")
				return
			}
		} else if !allowed || req.LeaseID != "" {
			fail("upload_not_authorized")
			return
		}
		if err := s.Scope().ReserveMemory(int(req.Size), network.ReservationPriorityHigh); err != nil {
			fail("busy")
			return
		}
		defer s.Scope().ReleaseMemory(int(req.Size))
		// Confirm authorization before accepting the body. The final receipt is
		// sent only after Vault.Put has committed the complete ciphertext.
		if err := writeFrame(s, response{OK: true}); err != nil {
			return
		}
		data := make([]byte, req.Size)
		if _, err := io.ReadFull(s, data); err != nil {
			_ = s.Reset()
			return
		}
		if hashData(data) != req.Hash {
			fail("hash_mismatch")
			return
		}
		var hash string
		var err error
		if authorize != nil {
			hash, err = n.vault.PutForLease(data, req.LeaseID)
		} else {
			hash, err = n.vault.Put(data)
		}
		if err != nil {
			fail("storage_write_failed")
			return
		}
		if hash != req.Hash {
			fail("hash_mismatch")
			return
		}
		_ = writeFrame(s, response{OK: true, Hash: hash, Size: req.Size})
	case "get":
		if req.Size != 0 || req.Index != 0 {
			fail("invalid_request")
			return
		}
		if err := s.Scope().ReserveMemory(storage.ShardSize, network.ReservationPriorityHigh); err != nil {
			fail("busy")
			return
		}
		defer s.Scope().ReleaseMemory(storage.ShardSize)
		data, err := n.vault.Get(req.Hash)
		if err != nil {
			fail("shard_unavailable")
			return
		}
		if len(data) == 0 || len(data) > storage.ShardSize || hashData(data) != req.Hash {
			fail("corrupt_shard")
			return
		}
		if err = writeFrame(s, response{OK: true, Hash: req.Hash, Size: uint32(len(data))}); err != nil {
			return
		}
		_ = n.writeBulk(n.ctx, s, data, nil)
	case "proof", "proofs":
		indices := []uint32{req.Index}
		if req.Op == "proofs" {
			// Use the existing request envelope so a pre-batch peer can
			// explicitly reject the operation and support a legacy retry.
			if req.Index != 0 || req.Size == 0 || req.Size > proof.MaxBatch ||
				readFrame(s, &indices) != nil || len(indices) != int(req.Size) {
				fail("invalid_request")
				return
			}
		} else if req.Size != 0 {
			fail("invalid_request")
			return
		}
		for _, index := range indices {
			if index >= storage.ShardSize/proof.LeafSize {
				fail("invalid_index")
				return
			}
		}
		if err := s.Scope().ReserveMemory(storage.ShardSize, network.ReservationPriorityAlways); err != nil {
			fail("busy")
			return
		}
		defer s.Scope().ReleaseMemory(storage.ShardSize)
		data, err := n.vault.Get(req.Hash)
		if err != nil {
			fail("shard_unavailable")
			return
		}
		// Vault.Get already checked the complete ciphertext against its hash.
		openings, err := proof.BuildBatch(data, indices)
		if err != nil {
			fail("invalid_index")
			return
		}
		// Individual frames keep the same bounded 16 KiB header limit.
		for i := range openings {
			if writeFrame(s, response{OK: true, Hash: req.Hash, Proof: &openings[i]}) != nil {
				return
			}
		}
	default:
		fail("unknown_operation")
	}
}
