package app

import (
	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/filecrypto"
	"brivacoin.local/ibr/pkg/storage"
	"context"
	"os"
	"path/filepath"
)

// A non-redundant puzzle keeps its already encrypted stage until owner
// deletion, outside the host vault. This is never counted as paid capacity.
func (s *Service) releaseUploadedStage(f *fileRecord) {
	if !f.KeepEncrypted {
		_ = os.RemoveAll(s.uploadStage(f.Lease.ID))
	}
}

func (s *Service) restoreEncryptedStage(ctx context.Context, f fileRecord, seed []byte, m *filecrypto.Manifest, tmp *os.File) error {
	if err := tmp.Truncate(0); err != nil {
		return err
	}
	if _, err := tmp.Seek(0, 0); err != nil {
		return err
	}
	return filecrypto.Decrypt(seed, m, func(hash string) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return localfs.Read(filepath.Join(s.uploadStage(f.Lease.ID), hash), storage.ShardSize)
	}, tmp)
}
