package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sync"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/filecrypto"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/repair"
	"brivacoin.local/ibr/pkg/rewards"
	"brivacoin.local/ibr/pkg/storage"
	"golang.org/x/sync/errgroup"
)

// At most two full ciphertext records can be in the storage/proof pipeline
// per process. Never start a transfer until all signed commitments are ready.
var stageSlots = make(chan struct{}, 2)

type stageBudget struct {
	mu      sync.Mutex
	pending uint64
}

func stageBytes(size int64, records, hosts int) uint64 {
	if hosts == 0 {
		return uint64(size) + uint64(records)*16
	}
	stripes, k := policy.RecoveryLayout(size, hosts, filecrypto.PlainChunkSize)
	var total uint64
	for i := 0; i < records; i++ {
		total += uint64(policy.RecoveryPieceBytes(size, hosts, stripes, k, i))
	}
	return total
}

func (b *stageBudget) reserve(dir string, need uint64) (func(), error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	free, err := storage.AvailableDiskBytes(dir)
	if err != nil {
		return nil, fmt.Errorf("checking encrypted staging space: %w", err)
	}
	if free < need || free-need < b.pending {
		return nil, fmt.Errorf("encrypted upload needs %.2f MB of local disk space, %.2f MB available after other uploads. No payment submitted", float64(need)/1e6, float64(free-min(free, b.pending))/1e6)
	}
	b.pending += need
	return func() { b.mu.Lock(); b.pending -= need; b.mu.Unlock() }, nil
}

func (s *Service) prepareCiphertext(ctx context.Context, seed []byte, q fileQuote, source io.Reader, stage string, candidates []storageCandidate, plan [][]int, puzzle bool, recoveryHosts int) (*filecrypto.Manifest, []rewards.Assignment, []repair.Placement, error) {
	release, err := s.fileRoute.staging.reserve(stage, stageBytes(q.Size, len(plan), recoveryHosts))
	if err != nil {
		return nil, nil, nil, err
	}
	defer release()
	// A block or reward round can start while the previous piece is being
	// written. Limit local work, and never lock the wallet for disk or proof I/O.
	g, work := errgroup.WithContext(ctx)
	g.SetLimit(s.bulk.priority.BulkWindow(2))
	roots := make([]string, len(plan))
	next := 0
	emit := func(hash string, data []byte) error {
		if next >= len(plan) {
			return errors.New("file grew during upload")
		}
		index := next
		next++
		select {
		case <-work.Done():
			return work.Err()
		case stageSlots <- struct{}{}:
		}
		buf := bytes.Clone(data)
		g.Go(func() error {
			defer func() { <-stageSlots }()
			if err := work.Err(); err != nil {
				return err
			}
			if err := localfs.AtomicWrite(filepath.Join(stage, hash), buf); err != nil {
				return err
			}
			roots[index] = proof.MerkleRoot(buf)
			if roots[index] == "" {
				return errors.New("invalid encrypted record")
			}
			return nil
		})
		return nil
	}
	var m *filecrypto.Manifest
	if recoveryHosts != 0 {
		m, err = filecrypto.EncryptRecovery(seed, q.Name, source, q.Size, recoveryHosts, emit)
	} else if puzzle {
		m, err = filecrypto.EncryptPuzzle(seed, q.Name, source, q.Size, len(plan), emit)
	} else {
		m, err = filecrypto.Encrypt(seed, q.Name, source, emit)
	}
	if writeErr := g.Wait(); writeErr != nil {
		return nil, nil, nil, writeErr
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, err
	}
	if len(m.Shards) != len(plan) {
		return nil, nil, nil, errors.New("file changed while encrypting")
	}
	var assignments []rewards.Assignment
	placements := make([]repair.Placement, len(plan))
	for index, sh := range m.Shards {
		var reps []p2p.Replica
		for _, i := range plan[index] {
			c := candidates[i]
			reps = append(reps, p2p.Replica{PeerID: c.peerID})
			assignments = append(assignments, rewards.Assignment{Hash: sh.Hash, Root: roots[index], Size: uint32(sh.Size), PeerID: c.peerID, Address: c.address})
		}
		placements[index] = repair.Placement{Hash: sh.Hash, Copies: len(reps), Replicas: reps}
	}
	return m, assignments, placements, nil
}
