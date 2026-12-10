package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"brivacoin.local/ibr/internal/community"
)

func TestVaultOnlyOpensOfficialProfile(t *testing.T) {
	base, install := t.TempDir(), t.TempDir()
	t.Setenv("IBR_DATA_DIR", base)
	profile, err := os.ReadFile("../../network/brivacoin-public.json")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(install, communityProfile)
	put := func(data []byte) {
		t.Helper()
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	deny := func() {
		t.Helper()
		if s, _, e := openCommunity(base, install); e == nil {
			s.Close()
			t.Fatal("accepted a missing or altered profile")
		}
	}
	deny()
	put(bytes.Replace(profile, []byte(community.OfficialGenesis), []byte(strings.Repeat("f", 64)), 1))
	deny()
	put(bytes.Replace(profile, []byte("1798761600"), []byte("1798765200"), 1))
	deny()
	if _, err := os.Stat(filepath.Join(base, "community")); !os.IsNotExist(err) {
		t.Fatal("unverified network reserved a wallet directory")
	}
	put(profile)
	s, cfg, err := openCommunity(base, install)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	state := s.State()
	if state.GenesisID != community.OfficialGenesis || state.AllocationMinGB != 10 || state.IsValidator || !state.Rotating || !state.HourlyPayouts || state.Screen != "setup" {
		t.Fatal("unexpected initial Vault state")
	}
	if _, err := s.StartNode("invalid-bootstrap", 10, "127.0.0.1", ""); err == nil || !strings.Contains(err.Error(), "custom network") {
		t.Fatal("custom bootstrap was not rejected")
	}
	if _, err := s.StartNode("invalid-profile", 10, "", path); err == nil || !strings.Contains(err.Error(), "custom network") {
		t.Fatal("custom profile was not rejected")
	}
	cfg.GenesisID = strings.Repeat("0", 64)
	if _, err := s.applySharedNetwork(localConfig{Network: cfg}); err == nil {
		t.Fatal("accepted a different saved network")
	}
	if err := os.WriteFile(filepath.Join(base, "community", "accepted-genesis-v1"), []byte(cfg.GenesisID), 0600); err != nil {
		t.Fatal(err)
	}
	deny()
}
