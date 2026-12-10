package app

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/internal/community"
	"brivacoin.local/ibr/internal/onion"
	"brivacoin.local/ibr/internal/peercontact"
)

func TestVolunteerBundleKeepsGenesisAndSurvivesMove(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	profile, err := os.ReadFile("../../network/brivacoin-public.json")
	must(err)
	base, install := t.TempDir(), t.TempDir()
	must(os.WriteFile(filepath.Join(install, communityProfile), profile, 0600))
	volunteer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0xcc}, 32))
	contact, err := peercontact.SignHint(volunteer, community.OfficialGenesis, onion.ParticipantHostname([32]byte{7}), now)
	must(err)
	signed, err := peercontact.EncodeHints([]peercontact.Record{contact}, community.OfficialGenesis, now)
	must(err)
	path := filepath.Join(install, peercontact.HintsFile)
	must(os.WriteFile(path, signed, 0600))
	check := func() {
		t.Helper()
		s, cfg, err := openCommunity(base, install)
		must(err)
		defer s.Close()
		if cfg.GenesisID != community.OfficialGenesis || len(cfg.OnionSeeds) != 2 || cfg.Ledger.CommitteeSize() != 2 {
			t.Fatal("bootstrap hint affected committee, identities or genesis")
		}
		book, err := peercontact.Open(filepath.Join(s.dir, "wallet-contacts.json"), community.OfficialGenesis)
		must(err)
		list := book.Routes(now)
		if len(list) != 1 || list[0].PeerID != contact.PeerID || len(book.List(now)) != 0 {
			t.Fatal("volunteer lost or publicly forwarded")
		}
		if _, err := s.PublicPeerHints(); err == nil {
			t.Fatal("wallet exported other peers without its own active Tor service")
		}
	}
	check()
	must(os.Remove(path))
	check()
	must(os.WriteFile(path, bytes.Replace(signed, []byte(contact.Hostname), []byte("10.0.0.12"), 1), 0600))
	check()
}
