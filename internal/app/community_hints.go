package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"time"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/internal/peercontact"
)

// Store only authenticated introductions in this genesis's own directory.
// An expired or malformed optional bundle cannot replace a working cache,
// prevent wallet access, select another ledger or authorize a vote.
func (s *Service) importCommunityHints(install, base string) {
	if s.fixedNetwork == nil || !s.fixedNetwork.Ledger.Rotating() {
		return
	}
	genesis := s.fixedNetwork.GenesisID
	path := filepath.Join(s.dir, peercontact.HintsFile)
	for _, root := range []string{install, base} {
		raw, err := localfs.Read(filepath.Join(root, peercontact.HintsFile), peercontact.MaxHintsBytes)
		if os.IsNotExist(err) {
			continue
		}
		now := time.Now()
		hints, parseErr := peercontact.LiveHints(raw, genesis, now)
		if err != nil || parseErr != nil {
			s.log("Optional public peer list expired or invalid. Using existing contacts.")
			continue
		}
		accepted, err := peercontact.EncodeHints(hints, genesis, now)
		if err != nil {
			continue
		}
		if old, e := localfs.Read(path, peercontact.MaxHintsBytes); e == nil && bytes.Equal(old, accepted) {
			return
		}
		if err := localfs.AtomicWrite(path, accepted); err != nil {
			s.log("Could not save optional public peer list. Using existing contacts.")
		}
		return
	}
}

func (s *Service) PublicPeerHints() ([]byte, error) {
	s.mu.Lock()
	n := s.node
	enabled := s.fixedNetwork != nil && s.fixedNetwork.Ledger.Rotating()
	s.mu.Unlock()
	if !enabled || n == nil {
		return nil, errors.New("Start the community wallet before exporting its public Tor contact.")
	}
	return n.PublicPeerHints()
}
