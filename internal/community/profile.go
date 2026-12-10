// Package community authenticates the signed public profile for Brivacoin Vault.
package community

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"

	"brivacoin.local/ibr/internal/meshcontact"
	"brivacoin.local/ibr/internal/sharedprofile"
	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/wallet"
)

const (
	ProfileName  = "brivacoin-public.json"
	Members      = 2
	profileLimit = 32 << 10
)

type identity struct {
	PublicKey []byte `json:"validator_key"`
	Proof     []byte `json:"proof"`
}

type contact struct {
	GenesisID string           `json:"genesis_id"`
	Address   string           `json:"address"`
	Seed      meshcontact.Seed `json:"seed"`
	Signature []byte           `json:"signature"`
}

type manifest struct {
	GenesisID  string        `json:"genesis_id"`
	Ledger     ledger.Config `json:"ledger"`
	Validators []identity    `json:"operators"`
	Contacts   []contact     `json:"contacts"`
}

func (c contact) payload() []byte {
	c.Signature = nil
	raw, _ := json.Marshal(c)
	return append([]byte("IBR/community/v1/contact\x00"), raw...)
}

// VerifyProfile checks both the claimed fingerprint and the actual ledger
// configuration. The file can supply authenticated contacts but cannot
// select the network, even if its signers agree on another fingerprint.
func VerifyProfile(raw []byte) ([]byte, error) {
	var m manifest
	if len(raw) == 0 || len(raw) > profileLimit || json.Unmarshal(raw, &m) != nil {
		return nil, errors.New("invalid or oversized public profile")
	}
	// Compare canonical JSON to reject duplicate keys and unrecognized fields.
	canonical, err := json.Marshal(m)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return nil, errors.New("unexpected fields or noncanonical public profile")
	}
	cfg := m.Ledger
	if m.GenesisID != OfficialGenesis || len(m.Validators) != Members ||
		len(m.Contacts) != Members || len(cfg.CommitteeAddresses) != Members ||
		len(cfg.Committee) != 0 || len(cfg.ValidatorPublicKey) != 0 || cfg.TestStarter != "" {
		return nil, errors.New("unexpected Brivacoin network or validator roster")
	}
	if _, err := ledger.New(cfg); err != nil || ledger.GenesisID(cfg) != OfficialGenesis ||
		!cfg.HourlyPayouts() || cfg.Quorum() != Members {
		return nil, errors.New("ledger configuration does not match the official Genesis")
	}

	seeds := make([]meshcontact.Seed, Members)
	for i, v := range m.Validators {
		if len(v.PublicKey) != ed25519.PublicKeySize ||
			wallet.AddressFromPublicKey(v.PublicKey) != cfg.CommitteeAddresses[i] ||
			!ed25519.Verify(v.PublicKey, append([]byte("IBR/community/v1/identity\x00"), v.PublicKey...), v.Proof) {
			return nil, errors.New("unverified validator identity")
		}
		c := m.Contacts[i]
		if c.Address != cfg.CommitteeAddresses[i] || c.GenesisID != OfficialGenesis ||
			!ed25519.Verify(v.PublicKey, c.payload(), c.Signature) {
			return nil, errors.New("unverified network contact")
		}
		seeds[i] = c.Seed
	}
	net := sharedprofile.Network{
		Transport: sharedprofile.TorMesh, Version: ledger.ProtocolVersion, GenesisID: OfficialGenesis, OnionSeeds: seeds,
		Ledger: sharedprofile.Ledger{ChainID: cfg.ChainID, GenesisTime: cfg.GenesisTime, CommitteeAddresses: cfg.CommitteeAddresses, EconomyVersion: cfg.EconomyVersion},
	}
	data, err := json.MarshalIndent(net, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if _, err = sharedprofile.Parse(data); err != nil {
		return nil, err
	}
	return data, nil
}
