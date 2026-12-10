package p2p

import (
	"brivacoin.local/ibr/pkg/storage"
	"context"
	"errors"
	"github.com/libp2p/go-libp2p/core/peer"
)

// SetUploadAuthorizer installs the paid-laboratory policy. Legacy unit tests
// may leave it nil to exercise the old explicit allowlist.
func (n *Node) SetUploadAuthorizer(fn func(context.Context, string, string, string, uint32) error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.uploadAuthorizer = fn
}
func (n *Node) FreeStorageSlots() uint64 {
	if n.vault == nil {
		return 0
	}
	s := n.vault.Stats()
	free := s.Usable/storage.ShardSize - int64(s.Shards)
	if free <= 0 {
		return 0
	}
	return uint64(free)
}

// ResolvePeer learns routing internally without embedding addresses in user-facing contacts.
func (n *Node) ResolvePeer(ctx context.Context, raw string) error {
	id, err := peer.Decode(raw)
	if err != nil {
		return errors.New("invalid peer")
	}
	if id == n.h.ID() {
		return nil
	}
	return n.discovery.resolve(ctx, id)
}

func (n *Node) LocalReservedBytes() uint64 {
	if n.vault == nil {
		return 0
	}
	return n.vault.ReservedBytes()
}
