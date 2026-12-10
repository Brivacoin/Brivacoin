package p2p

import (
	"context"
	"errors"
	"strconv"
	"sync"

	"brivacoin.local/ibr/pkg/storage"
)

var ErrUnattributedReplica = storage.ErrUnattributedReplica

// Callers validate the hash first. A fixed set of locks bounds memory usage.
func (n *Node) shardLock(hash string) *sync.Mutex {
	b, _ := strconv.ParseUint(hash[:4], 16, 16)
	return &n.shardLocks[int(b)%len(n.shardLocks)]
}

// PurgeAuthorized serializes the authority's exact lease/hash decision with
// writes and repairs. The underlying vault also checks the recorded provenance.
func (n *Node) PurgeAuthorized(ctx context.Context, leaseID, hash string, authorize func(context.Context) error) error {
	if ctx == nil || n.vault == nil || !validHash(hash) || !validHash(leaseID) || authorize == nil {
		return errors.New("invalid replica release")
	}
	mutation := n.shardLock(hash)
	mutation.Lock()
	defer mutation.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	// The upload policy may have changed since this lease stored its bytes.
	// Use the current deletion authorization and the vault's durable provenance.
	if err := authorize(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return n.vault.ReleaseLease(hash, leaseID)
}
