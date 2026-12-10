package meshcontact

import (
	"errors"

	"brivacoin.local/ibr/internal/onion"
	"github.com/libp2p/go-libp2p/core/peer"
)

type Seed struct {
	PeerID   string `json:"peer_id"`
	Hostname string `json:"hostname"`
}

// Directory endpoints are pinned by the packaged profile, never received from peers.
func Validate(seeds []Seed) error {
	if len(seeds) == 0 || len(seeds) > 8 {
		return errors.New("provide one to eight Tor participant contacts")
	}
	seen := make(map[string]bool)
	for _, s := range seeds {
		id, err := peer.Decode(s.PeerID)
		if err != nil || id.String() != s.PeerID || !onion.ValidHost(s.Hostname) || seen[s.PeerID] || seen[s.Hostname] {
			return errors.New("invalid or duplicate Tor mesh contact")
		}
		seen[s.PeerID], seen[s.Hostname] = true, true
	}
	return nil
}
