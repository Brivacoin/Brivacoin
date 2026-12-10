package p2p

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"brivacoin.local/ibr/internal/localfs"
)

const maxRememberedPeers = 32

// Past advertisements can supply candidate routes for a fresh authenticated
// exchange. They never become current storage offers or admission evidence.
func (n *Node) remembered(records []advertisement) []advertisement {
	if n.relayPaths == nil {
		return nil
	}
	now := time.Now()
	latest := make(map[string]advertisement)
	for _, ad := range records {
		when := time.Unix(ad.IssuedAt, 0)
		if ad.PeerID == n.ID() || when.After(now.Add(advertisementSkew)) || now.Sub(when) > 7*24 * time.Hour {
			continue
		}
		r, err := validateAdvertisement(ad, n.networkName, n.genesisHash, n.allowPrivate, when)
		if err != nil || len(r.info.Addrs) == 0 {
			continue
		}
		allCircuits := true
		for _, a := range r.info.Addrs {
			if !n.relayPaths.isCircuit(a) {
				allCircuits = false
				break
			}
		}
		if allCircuits && ad.Sequence > latest[ad.PeerID].Sequence {
			latest[ad.PeerID] = ad
		}
	}
	valid := make([]advertisement, 0, len(latest))
	for _, ad := range latest {
		valid = append(valid, ad)
	}
	sort.Slice(valid, func(i, j int) bool { return valid[i].Sequence > valid[j].Sequence })
	if len(valid) > maxRememberedPeers {
		valid = valid[:maxRememberedPeers]
	}
	return valid
}

func (n *Node) loadRoutes() []advertisement {
	if n.cachePath == "" {
		return nil
	}
	b, err := localfs.Read(n.cachePath, 512 << 10)
	if err != nil {
		return nil
	}
	var ads []advertisement
	if json.Unmarshal(b, &ads) != nil || len(ads) > maxRememberedPeers {
		return nil
	}
	return n.remembered(ads)
}

func (n *Node) saveRoutes() {
	if n.cachePath == "" {
		return
	}
	old := n.loadRoutes()
	n.discovery.mu.Lock()
	for _, r := range n.discovery.records {
		old = append(old, cloneAdvertisement(r.ad))
	}
	n.discovery.mu.Unlock()
	ads := n.remembered(old)
	if len(ads) == 0 {
		// Do not create an empty cache; stale records will fail validation.
		return
	}
	if b, err := json.Marshal(ads); err == nil {
		_ = localfs.AtomicWrite(n.cachePath, b)
	}
}

func (n *Node) restoreRoutes() {
	defer n.wg.Done()
	ads := n.loadRoutes()
	for _, ad := range ads {
		if n.ctx.Err() != nil {
			return
		}
		if len(ad.Addresses) == 0 {
			continue
		}
		ctx, stop := context.WithTimeout(n.ctx, 10 * time.Second)
		for _, route := range ad.Addresses {
			if err := n.Connect(ctx, route); err == nil {
				break
			}
		}
		stop()
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-n.ctx.Done():
			n.saveRoutes()
			return
		case <-ticker.C:
			n.saveRoutes()
		}
	}
}
