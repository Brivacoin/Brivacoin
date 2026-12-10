package p2p

import "errors"

// Called only by the local mailbox after checking the wallet signatures and
// confirmed transaction. Mail shares the same physical vault quota as files.
func (n *Node) StoreMailChunk(data []byte, lease string) error {
	if n.vault == nil {
		return errors.New("storage unavailable")
	}
	_, err := n.vault.PutForLease(data, lease)
	return err
}
func (n *Node) ReadMailChunk(hash string) ([]byte, error) {
	if n.vault == nil {
		return nil, errors.New("storage unavailable")
	}
	return n.vault.Get(hash)
}
func (n *Node) ReleaseMailChunk(hash, lease string) error {
	if n.vault == nil {
		return errors.New("storage unavailable")
	}
	return n.vault.ReleaseLease(hash, lease)
}
