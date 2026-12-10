package app

import (
	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/filecrypto"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/storage"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// An older catalog only has the contiguous prefix count. New catalogs
// journal a bit per acknowledged destination including out-of-order replies.
func validReceiptMasks(f fileRecord) bool {
	if len(f.ReceiptMasks) == 0 {
		return true
	}
	if (f.PendingUpload == nil && !f.ReservedUpload) || len(f.ReceiptMasks) != len(f.Placements) {
		return false
	}
	complete := 0
	for i, p := range f.Placements {
		if len(p.Replicas) < 1 || len(p.Replicas) > 4 {
			return false
		}
		mask := byte(1<<len(p.Replicas) - 1)
		if f.ReceiptMasks[i]&^mask != 0 {
			return false
		}
		if f.ReceiptMasks[i] == mask {
			complete++
		}
	}
	return complete == f.UploadedShards
}

type shardJob struct {
	index, copyIndex int
	peer, hash       string
	size             int64
}
type shardResult struct {
	job shardJob
	err error
}

// Wait for one result, then collect only replies already available. The
// coordinator snapshots this batch once, before it schedules any new work.
// No timer or slow sibling can delay the first durable acknowledgement.
func collectShardResults(replies <-chan shardResult, batch *[maxBulk]shardResult) []shardResult {
	batch[0] = <-replies
	for i := 1; i < len(batch); i++ {
		select {
		case batch[i] = <-replies:
		default:
			return batch[:i]
		}
	}
	return batch[:]
}

func (s *Service) sendStagedShards(ctx context.Context, f *fileRecord) error {
	// Persist the original route even across automatic retries and restarts.
	if s.fileRoutePaused(f) {
		return errors.New(relayPaused)
	}
	ctx = p2p.WithFileRoute(ctx, s.activeUploadMode(f))
	if !validReceiptMasks(*f) || f.UploadedShards < 0 || f.UploadedShards > len(f.Placements) {
		return errors.New("invalid saved shard receipts")
	}
	masks := slices.Clone(f.ReceiptMasks)
	if len(masks) == 0 {
		masks = make([]byte, len(f.Placements))
		for i := range f.UploadedShards {
			masks[i] = byte(1<<len(f.Placements[i].Replicas) - 1)
		}
	}
	type pair struct{ hash, peer string }
	expected := make(map[pair]int64, len(f.Lease.Assignments))
	for _, a := range f.Lease.Assignments {
		expected[pair{a.Hash, a.PeerID}] = int64(a.Size)
	}
	var jobs []shardJob
	var done int64
	for i, p := range f.Placements {
		if !storage.ValidHash(p.Hash) || len(p.Replicas) < 1 || len(p.Replicas) > 4 {
			return errors.New("invalid staged shard")
		}
		for r, h := range p.Replicas {
			key := pair{p.Hash, h.PeerID}
			size := expected[key]
			if size <= 0 || size > storage.ShardSize {
				return errors.New("placement differs from approved lease")
			}
			delete(expected, key)
			if masks[i]&(1<<r) != 0 {
				done += size
				continue
			}
			jobs = append(jobs, shardJob{i, r, h.PeerID, p.Hash, size})
		}
	}
	if len(expected) != 0 {
		return errors.New("incomplete staged lease")
	}
	flow, stop := s.bulk.startFlow(f.ID, "upload", uploadWireBytes(f.Lease), done)
	defer stop()
	flow.describeRoute(ctx, fileHostCount(f))
	started, previous := time.Now(), f.SavedNanos
	stage := s.uploadStage(f.Lease.ID)
	leaseID := f.Lease.ID
	send := func(j shardJob) error {
		if err := flow.acquire(ctx); err != nil {
			return err
		}
		defer flow.release()
		data, err := localfs.Read(filepath.Join(stage, j.hash), storage.ShardSize)
		if err != nil {
			return err
		}
		hash := sha256.Sum256(data)
		if int64(len(data)) != j.size || hex.EncodeToString(hash[:]) != j.hash {
			return errors.New("staged shard changed")
		}
		_, timing, err := s.node.PutForLeaseTimed(ctx, j.peer, data, leaseID, flow.add)
		if ctx.Err() == nil {
			s.fileRoute.history.note(p2p.FileRoute(ctx), j.peer, j.size, timing, err)
		}
		return err
	}
	// Only this coordinator updates the catalog. Drain every in-flight
	// acknowledgement before releasing the document lock, including on cancel.
	replies := make(chan shardResult, maxBulk)
	active := map[string]int{}
	running := 0
	// A rejected destination must not strand unsent copies on healthy
	// hosts. Pause only that destination until the normal durable retry.
	blocked := make(map[string]bool)
	var peerFailure, failure error
	for len(jobs) > 0 || running > 0 {
		if failure == nil {
			failure = ctx.Err()
		}
		for failure == nil && running < flow.window() && len(jobs) > 0 {
			i := slices.IndexFunc(jobs, func(j shardJob) bool { return !blocked[j.peer] && active[j.peer] < p2p.ParallelShardStreams })
			if i < 0 {
				break
			}
			j := jobs[i]
			jobs = slices.Delete(jobs, i, i+1)
			running++
			active[j.peer]++
			go func() { replies <- shardResult{j, send(j)} }()
		}
		if running == 0 {
			break
		}
		var batch [maxBulk]shardResult
		updated := false
		for _, r := range collectShardResults(replies, &batch) {
			running--
			active[r.job.peer]--
			if r.err != nil {
				blocked[r.job.peer] = true
				if peerFailure == nil {
					peerFailure = r.err
				}
				continue
			}
			updated = true
			flow.acknowledge(r.job.size)
			i := r.job.index
			masks[i] |= 1 << r.job.copyIndex
			if masks[i] == byte(1<<len(f.Placements[i].Replicas)-1) {
				f.UploadedShards++
			}
		}
		if !updated {
			continue
		}
		// Only count active transmission through each durable host receipt.
		// The wallet queue, offline intervals and block wait are excluded.
		if f.Puzzle {
			f.SavedNanos = previous + time.Since(started).Nanoseconds()
		}
		f.ReceiptMasks = slices.Clone(masks)
		if err := s.storeRecord(*f); err != nil && failure == nil {
			failure = err
		}
	}
	if failure != nil {
		return failure
	}
	return peerFailure
}

func (f *bulkFlow) describeRoute(ctx context.Context, hosts int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Transport, f.Hosts = p2p.FileRoute(ctx), hosts
}

// Fetch a bounded window concurrently. Pass results to authenticated
// decryption strictly in manifest order. On failure, stop and join all work.
func (s *Service) downloadShards(parent context.Context, seed []byte, m *filecrypto.Manifest, byHash map[string][]p2p.Replica, dst io.Writer) error {
	ctx, cancel := context.WithCancel(parent)
	var wg sync.WaitGroup
	var total int64
	for _, sh := range m.Shards {
		total += int64(sh.Size)
	}
	flow, end := s.bulk.startFlow(m.ID, "download", total, 0)
	defer func() { cancel(); wg.Wait(); end() }()
	flow.describeRoute(ctx, 0)
	if m.RecoveryHosts > 0 {
		return filecrypto.DecryptRecovery(ctx, seed, m, func(c context.Context, sh filecrypto.Shard) ([]byte, error) {
			reps := byHash[sh.Hash]
			if err := flow.acquire(c); err != nil {
				return nil, err
			}
			defer flow.release()
			return s.fetchAssigned(c, sh.Hash, reps, flow.add)
		}, dst)
	}
	type result struct {
		data []byte
		err  error
	}
	pending := make(map[int]chan result)
	next, read := 0, 0
	fill := func() {
		for next < len(m.Shards) && next-read < flow.window() {
			index := next
			sh := m.Shards[index]
			next++
			ch := make(chan result, 1)
			pending[index] = ch
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := flow.acquire(ctx); err != nil {
					ch <- result{nil, err}
					return
				}
				defer flow.release()
				// Spread consecutive reads across the approved replicas.
				reps := byHash[sh.Hash]
				if len(reps) > 1 {
					offset := index % len(reps)
					reps = append(slices.Clone(reps[offset:]), reps[:offset]...)
				}
				if m.Version == filecrypto.PuzzleVersion {
					data, err := s.fetchAssigned(ctx, sh.Hash, reps, flow.add)
					ch <- result{data, err}
					return
				}
				data, err := s.node.FetchProgress(ctx, sh.Hash, reps, flow.add)
				ch <- result{data, err}
			}()
		}
	}
	return filecrypto.Decrypt(seed, m, func(hash string) ([]byte, error) {
		if read >= len(m.Shards) || m.Shards[read].Hash != hash {
			return nil, errors.New("unexpected manifest order")
		}
		fill()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case r := <-pending[read]:
			delete(pending, read)
			read++
			return r.data, r.err
		}
	}, dst)
}
