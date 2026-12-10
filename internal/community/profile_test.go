package community

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"brivacoin.local/ibr/internal/sharedprofile"
)

func TestOfficialProfile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "network", ProfileName))
	if err != nil {
		t.Fatal(err)
	}
	data, err := VerifyProfile(raw)
	if err != nil {
		t.Fatal(err)
	}
	n, err := sharedprofile.Parse(data)
	if err != nil || n.GenesisID != OfficialGenesis || n.Transport != sharedprofile.TorMesh || len(n.OnionSeeds) != Members {
		t.Fatalf("unexpected verified profile %v: %v", n, err)
	}

	for name, modify := range map[string]func(*manifest){
		"different fingerprint":                  func(m *manifest) { m.GenesisID = strings.Repeat("a", 64) },
		"altered time with original fingerprint": func(m *manifest) { m.Ledger.GenesisTime += 3600 },
		"altered chain":                          func(m *manifest) { m.Ledger.ChainID += "a" },
		"truncated key":                          func(m *manifest) { m.Validators[0].PublicKey = []byte{1} },
		"changed identity":                       func(m *manifest) { m.Validators[0].PublicKey[0] ^= 1 },
		"invalid proof":                          func(m *manifest) { m.Validators[1].Proof[0] ^= 1 },
		"invalid signature":                      func(m *manifest) { m.Contacts[0].Signature[0] ^= 1 },
		"replaced contact":                       func(m *manifest) { m.Contacts[0].Seed = m.Contacts[1].Seed },
		"missing contact":                        func(m *manifest) { m.Contacts = m.Contacts[:1] },
		"duplicate contact":                      func(m *manifest) { m.Contacts[1] = m.Contacts[0] },
	} {
		t.Run(name, func(t *testing.T) {
			var m manifest
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			modify(&m)
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyProfile(b); err == nil {
				t.Fatal("accepted a modified profile")
			}
		})
	}
	duplicate := bytes.Replace(raw, []byte(`"genesis_id":`), []byte(`"genesis_id":"unexpected","genesis_id":`), 1)
	for _, b := range [][]byte{nil, duplicate, append(bytes.Repeat([]byte{' '}, profileLimit), raw...)} {
		if _, err := VerifyProfile(b); err == nil {
			t.Fatal("accepted malformed or oversized input")
		}
	}
}

func TestOnlyOfficialPin(t *testing.T) {
	pin := PinPrefix + OfficialGenesis + "]"
	if err := VerifyPin(pin, OfficialGenesis); err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("a", 64)
	for _, pair := range [][2]string{
		{pin, other},
		{PinPrefix + other + "]", other},
		{PinPrefix + other + "]", OfficialGenesis},
		{"", OfficialGenesis},
	} {
		if err := VerifyPin(pair[0], pair[1]); err == nil {
			t.Fatal("accepted a mismatched or unofficial pin")
		}
	}
}
