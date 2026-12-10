package app

import (
	"brivacoin.local/ibr/internal/community"
	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/internal/sharedprofile"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const releaseGenesis = community.PinPrefix + community.OfficialGenesis + "]"
const communityProfile = community.ProfileName

func openCommunity(base, install string) (*Service, NetworkConfig, error) {
	var zero NetworkConfig
	if base == "" {
		root, err := os.UserConfigDir()
		if err != nil {
			return nil, zero, err
		}
		base = filepath.Join(root, "Brivacoin")
	}
	raw, err := localfs.Read(filepath.Join(install, communityProfile), 32<<10)
	if os.IsNotExist(err) {
		raw, err = localfs.Read(filepath.Join(base, communityProfile), 32<<10)
	}
	if err != nil {
		return nil, zero, errors.New("Brivacoin 1.0.0 needs brivacoin-public.json beside the application. Obtain the signed public profile from the network release, then reopen Vault. Your existing wallet is unchanged.")
	}
	canonical, err := community.VerifyProfile(raw)
	if err != nil {
		return nil, zero, fmt.Errorf("invalid signed Brivacoin launch profile: %w", err)
	}
	cfg, err := validatedSharedNetwork(canonical)
	if err != nil {
		return nil, zero, err
	}
	if !cfg.Ledger.PairNetwork() || !cfg.Ledger.HourlyPayouts() || cfg.Ledger.TestStarter != "" || cfg.Transport != sharedprofile.TorMesh || cfg.Ledger.CommitteeSize() != community.Members {
		return nil, zero, errors.New("incompatible launch profile")
	}
	if err := community.VerifyPin(releaseGenesis, cfg.GenesisID); err != nil {
		return nil, zero, err
	}
	if err := verifyLocalGenesis(base, cfg); err != nil {
		return nil, zero, err
	}
	s, err := newService(filepath.Join(base, "community", cfg.GenesisID))
	if err != nil {
		return nil, zero, err
	}
	s.fixedNetwork = &cfg
	s.publicTestnet = true // existing Tor-only participant, placement and sync paths
	s.importCommunityHints(install, base)
	return s, cfg, nil
}
