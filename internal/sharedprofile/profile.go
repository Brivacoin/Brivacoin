// Package sharedprofile validates the local network configuration.
package sharedprofile

import (
	"brivacoin.local/ibr/internal/meshcontact"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"brivacoin.local/ibr/pkg/policy"
)

const Port = 47000
const MaxBytes = 1 << 20

// Explicit fields prevent copying unrelated local configuration or secrets.
type Ledger struct {
	TestStarter        string   `json:"test_starter,omitempty"`
	EconomyVersion     uint8    `json:"economy_version,omitempty"`
	ChainID            string   `json:"chain_id"`
	GenesisTime        int64    `json:"genesis_time"`
	CommitteeAddresses []string `json:"committee_addresses,omitempty"`
	ValidatorPublicKey []byte   `json:"validator_public_key"`
}
type Network struct {
	OnionSeeds      []meshcontact.Seed `json:"onion_seeds,omitempty"`
	Transport       string             `json:"transport,omitempty"`
	OnionHost       string             `json:"onion_host,omitempty"`
	ExtraOnions     []string           `json:"extra_onions,omitempty"`
	GenesisID       string             `json:"genesis_id"`
	Version         int                `json:"version"`
	Ledger          Ledger             `json:"ledger"`
	AuthorityPeerID string             `json:"authority_peer_id"`
	Bootstrap       []string           `json:"bootstrap"`
	Relays          []string           `json:"relays,omitempty"`
}

var peerID = regexp.MustCompile(`^[1-9A-HJ-NP-Za-km-z]{30,100}$`)
var chainID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{2,63}$`)

func privateIPv4(s string) bool {
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is4() && a.IsPrivate()
}
func validateHeader(n Network) error {
	raw, err := hex.DecodeString(n.GenesisID)
	secondsPerSlot := int64(3600)
	if n.Ledger.EconomyVersion == policy.UpfrontEconomyVersion || policy.IsLab(n.Ledger.ChainID) {
		secondsPerSlot = policy.LabSecondsPerSlot
	}
	validSigner := len(n.Ledger.ValidatorPublicKey) == 32 && peerID.MatchString(n.AuthorityPeerID) && len(n.Ledger.CommitteeAddresses) == 0
	if n.Transport == TorMesh {
		count := len(n.Ledger.CommitteeAddresses)
		rosterOK := count >= 3 && count <= 31
		if suffix, pair := strings.CutPrefix(n.Ledger.ChainID, policy.PublicBetaPrefix+"community-pair-v1-"); pair {
			if len(suffix) != 27 || (suffix[0] != 's' && suffix[0] != 'f') || (suffix[1] != '0' && suffix[1] != '1') || suffix[2] != '-' {
				return errors.New("invalid pair policy")
			}
			if _, err := hex.DecodeString(suffix[3:]); err != nil {
				return errors.New("invalid pair commitment")
			}
			expected := 2
			if suffix[0] == 'f' {
				expected = 1
			}
			rosterOK = count == 2 && n.Ledger.CommitteeAddresses[0] != n.Ledger.CommitteeAddresses[1] &&
				len(n.OnionSeeds) == expected && n.Ledger.TestStarter == "" && n.Ledger.EconomyVersion == policy.HourlyDualVersion &&
				n.Ledger.GenesisTime > 0 && n.Ledger.GenesisTime%3600 == 0
		}
		validSigner = len(n.Ledger.ValidatorPublicKey) == 0 && n.AuthorityPeerID == "" && rosterOK && sort.StringsAreSorted(n.Ledger.CommitteeAddresses)
	}
	if n.Ledger.EconomyVersion > policy.HourlyDualVersion || err != nil || len(raw) != 32 || strings.ToLower(n.GenesisID) != n.GenesisID || n.Version != 6 || !chainID.MatchString(n.Ledger.ChainID) || n.Ledger.GenesisTime < 0 || n.Ledger.GenesisTime%secondsPerSlot != 0 || !validSigner {
		return errors.New("invalid protocol v6 network header")
	}
	return nil
}
func decode(raw []byte, dst any, strict bool) error {
	if len(raw) == 0 || len(raw) > MaxBytes {
		return errors.New("invalid configuration size")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if strict {
		d.DisallowUnknownFields()
	}
	if err := d.Decode(dst); err != nil {
		return errors.New("invalid network JSON")
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing network JSON")
	}
	return nil
}

// Parse rejects unpinned ports, public destinations, additional relay addresses,
// unknown fields and empty profiles. This is intentionally not a public seed list.
func Parse(raw []byte) (Network, error) {
	var n Network
	if err := decode(raw, &n, true); err != nil {
		return n, err
	}
	if err := validateHeader(n); err != nil {
		return n, err
	}
	if n.Transport == TorMesh {
		if n.OnionHost != "" || len(n.Bootstrap)+len(n.ExtraOnions)+len(n.Relays) != 0 {
			return n, errors.New("Tor mesh requires only participant meeting points")
		}
		return n, meshcontact.Validate(n.OnionSeeds)
	}
	if len(n.OnionSeeds) != 0 {
		return n, errors.New("participant meeting points require Tor mesh")
	}
	if n.Transport == TorRelay {
		return n, validateOnion(n)
	}
	if n.OnionHost != "" || len(n.ExtraOnions) > 0 {
		return n, errors.New("onion host requires Tor transport")
	}
	if n.Transport == Internet {
		return n, validateInternet(n)
	}
	if n.Transport != "" || len(n.Bootstrap) == 0 || len(n.Bootstrap) > 8 || len(n.Relays) != 0 {
		return n, errors.New("invalid shared LAN bootstrap list")
	}
	seen := map[string]bool{}
	for _, a := range n.Bootstrap {
		p := strings.Split(a, "/")
		if len(p) != 7 || p[0] != "" || p[1] != "ip4" || !privateIPv4(p[2]) || p[3] != "tcp" || p[4] != fmt.Sprint(Port) || p[5] != "p2p" || p[6] != n.AuthorityPeerID || seen[a] {
			return n, errors.New("invalid pinned LAN bootstrap address")
		}
		seen[a] = true
	}
	return n, nil
}
