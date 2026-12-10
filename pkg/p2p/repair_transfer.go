package p2p

import (
	"context"
	"errors"

	"brivacoin.local/ibr/pkg/storage"
)

// ReadReplica targets exactly one authenticated holder, without discovery-based
// fallback. A read-back from another host cannot confirm a repair receipt.
func (n *Node) ReadReplica(ctx context.Context, id, hash string) ([]byte, error) {
	if !validHash(hash) {
		return nil, errors.New("invalid shard hash")
	}
	data, err := n.fetchOne(ctx, hash, id)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > storage.ShardSize || hashData(data) != hash {
		return nil, errors.New("invalid repair ciphertext")
	}
	return data, nil
}

func (n *Node) StoreRepair(ctx context.Context, id, leaseID string, data []byte) error {
	if id != n.ID() {
		_, err := n.PutForLease(ctx, id, data, leaseID)
		return err
	}
	if n.vault == nil || !validHash(leaseID) || len(data) == 0 || len(data) > storage.ShardSize {
		return errors.New("invalid local repair write")
	}
	n.mu.Lock()
	authorize := n.uploadAuthorizer
	n.mu.Unlock()
	if authorize == nil {
		return errors.New("local repair admission unavailable")
	}
	hash := hashData(data)
	mutation := n.shardLock(hash)
	mutation.Lock()
	defer mutation.Unlock()
	if err := authorize(ctx, id, leaseID, hash, uint32(len(data))); err != nil {
		return err
	}
	got, err := n.vault.PutForLease(data, leaseID)
	if err != nil {
		return err
	}
	if got != hash {
		return errors.New("local repair digest mismatch")
	}
	return nil
}

func (n *Node) HasLeaseReplica(hash, lease string) bool {
	return n.vault != nil && n.vault.HasLease(hash, lease)
}
