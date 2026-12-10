package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"brivacoin.local/ibr/internal/community"
	"brivacoin.local/ibr/internal/sharedprofile"
)

// NewFixedDesktop always verifies the signed Brivacoin profile before opening a wallet.
// A data directory override changes only the local storage location.
func NewFixedDesktop(dataDir string) (*Service, error) {
	if dataDir == "" {
		dataDir = os.Getenv("IBR_DATA_DIR")
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	s, _, err := openCommunity(dataDir, desktopPackageDir(exe))
	return s, err
}

func validatedSharedNetwork(raw []byte) (NetworkConfig, error) {
	var cfg NetworkConfig
	if _, err := sharedprofile.Parse(raw); err != nil {
		return cfg, fmt.Errorf("invalid Brivacoin network profile: %w", err)
	}
	if err := decodeConfig(raw, &cfg); err != nil {
		return cfg, err
	}
	if err := validateNetwork(cfg); err != nil {
		return cfg, err
	}
	if err := community.VerifyPin(releaseGenesis, cfg.GenesisID); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (s *Service) applySharedNetwork(cfg localConfig) (localConfig, error) {
	if s.fixedNetwork == nil {
		return cfg, errors.New("missing signed Brivacoin network profile")
	}
	pinned := *s.fixedNetwork
	if cfg.Network.GenesisID != "" && (cfg.Network.GenesisID != pinned.GenesisID || cfg.Network.AuthorityPeerID != pinned.AuthorityPeerID || cfg.Network.Transport != pinned.Transport) {
		return cfg, errors.New("saved wallet network differs from the signed Brivacoin profile")
	}
	cfg.Network = pinned
	if pinned.Transport == sharedprofile.TorMesh {
		cfg.AllowPrivate = true
		cfg.Listen = []string{"/ip4/0.0.0.0/tcp/0", "/ip6/::/tcp/0"}
	}
	return cfg, nil
}

func (s *Service) checkFixedArguments(bootstrapText, networkConfigPath string) error {
	if s.fixedNetwork == nil || s.fixedNetwork.GenesisID != community.OfficialGenesis ||
		strings.TrimSpace(bootstrapText) != "" || strings.TrimSpace(networkConfigPath) != "" {
		return errors.New("Vault requires its original public profile and does not accept custom network settings")
	}
	return nil
}

// Tor and the packaged participant profile live beside the .app on macOS.
func desktopPackageDir(exe string) string {
	dir := filepath.Dir(exe)
	if filepath.Base(dir) == "MacOS" && filepath.Base(filepath.Dir(dir)) == "Contents" {
		return filepath.Dir(filepath.Dir(filepath.Dir(dir)))
	}
	return dir
}
