package app

import (
	"brivacoin.local/ibr/internal/community"
	"brivacoin.local/ibr/internal/localfs"
	"errors"
	"os"
	"path/filepath"
)

// An existing wallet directory must agree with the application's immutable network.
func verifyLocalGenesis(base string, c NetworkConfig) error {
	if err := community.VerifyPin(releaseGenesis, c.GenesisID); err != nil {
		return err
	}
	root := filepath.Join(base, "community")
	if err := localfs.PrivateDir(root); err != nil {
		return err
	}
	pin := filepath.Join(root, "accepted-genesis-v1")
	if err := localfs.WriteNew(pin, []byte(c.GenesisID)); err == nil {
		return nil
	} else if !os.IsExist(err) {
		return err
	}
	raw, err := localfs.Read(pin, 64)
	if err != nil || string(raw) != c.GenesisID {
		return errors.New("this installation is locked to another Genesis. Preserve the original data and restore its signed profile")
	}
	return nil
}
