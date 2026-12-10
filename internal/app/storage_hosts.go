package app

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"brivacoin.local/ibr/internal/sharedprofile"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/policy"
)

func (s *Service) usePuzzle() bool {
	return s.publicTestnet || s.cfg.Network.Transport == sharedprofile.TorMesh
}

func (s *Service) uploadDiscoveryWait() time.Duration {
	if s.cfg.Network.Transport == sharedprofile.TorMesh {
		return 45 * time.Second
	}
	return 0
}

// A newly unlocked mesh client can have a saved balance while Tor is still
// joining the network. Give it one bounded chance to reconnect before the
// first quote check. No lease, nonce, fee or file is committed during discovery.
func (s *Service) syncBeforeUpload(ctx context.Context) error {
	wait := s.uploadDiscoveryWait()
	if wait == 0 {
		_, err := s.rpc.Sync(ctx, s.cfg.Network.AuthorityPeerID)
		return err
	}
	attempt, stop := context.WithTimeout(ctx, wait)
	defer stop()
	for {
		if s.node.Peers() > 0 {
			_, err := s.rpc.Sync(attempt, s.cfg.Network.AuthorityPeerID)
			if err == nil || s.node.Peers() > 0 {
				return err
			}
		}
		select {
		case <-attempt.Done():
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return errors.New("waiting for a remote ledger replica; no payment was submitted")
		case <-time.After(time.Second):
		}
	}
}

// Freshly connected onion peers have no advertised IP. Use only the signed
// storage advertisements, then verify each wallet binding and live capacity.
// Rebuild the whole plan after a failed search so stale offers are not added
// across attempts. Limit concurrent probes, including during a cold start.
func (s *Service) planUploadHosts(ctx context.Context, count int, wait time.Duration) ([]storageCandidate, [][]int, error) {
	if wait > 0 {
		if p2p.FileRoute(ctx) == "relay" {
			// The ledger has already synchronized. A relay transfer does not
			// need to block on the full mesh rejoin budget a second time.
			wait = min(wait, 12*time.Second)
		}
		search, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		ctx = search
	}
	searchError := func() error {
		if ctx.Err() == context.DeadlineExceeded && p2p.FileRoute(ctx) == "relay" {
			return errors.New("no available relay path; select Relay only or Auto on three connected computers, no payment submitted")
		}
		return ctx.Err()
	}
	announced := false
	for {
		if ctx.Err() != nil {
			return nil, nil, searchError()
		}
		candidates, err := s.liveUploadHosts(ctx, count, announced)
		if err != nil && ctx.Err() != nil {
			return nil, nil, searchError()
		}
		if err == nil {
			caps := make([]uint64, len(candidates))
			for i, c := range candidates {
				caps[i] = c.slots
			}
			var plan [][]int
			if s.usePuzzle() {
				plan, err = policy.PlanPuzzle(count, caps)
			} else {
				plan, err = policy.PlanStorage(count, caps)
			}
			if err == nil {
				return candidates, plan, nil
			}
		}
		if wait == 0 {
			return nil, nil, err
		}
		if !announced {
			s.log("Looking for online storage with enough free space. No payment has been submitted.")
			announced = true
		}
		select {
		case <-ctx.Done():
			if ctx.Err() == context.Canceled || p2p.FileRoute(ctx) == "relay" {
				return nil, nil, searchError()
			}
			return nil, nil, errors.New("no verified storage host with enough free space responded in time; no payment was submitted")
		case <-time.After(2 * time.Second):
		}
	}
}

const (
	uploadProbeWorkers = 6
	uploadProbeBudget  = 24
	uploadProbeTimeout = 8 * time.Second
	// Preserve extra copies when another host is slightly slower. Once one
	// complete placement exists, a silent peer cannot hold the whole search
	// until the eight-second probe deadline.
	uploadCopyGrace = 2 * time.Second
)

func (s *Service) liveUploadHosts(ctx context.Context, count int, retry bool) ([]storageCandidate, error) {
	node, rpc := s.node, s.rpc
	hints := func() ([]string, int) {
		// The signed cache is shuffled on each read. Keep that random order
		// within each group but give already connected providers first chance.
		var online, cold []string
		for _, p := range node.KnownStorageProviders() {
			id := p.ID.String()
			if id == node.ID() {
				continue
			}
			if len(node.Host().Network().ConnsToPeer(p.ID)) > 0 {
				online = append(online, id)
			} else {
				cold = append(cold, id)
			}
		}
		if s.usePuzzle() {
			s.fileRoute.history.rank(p2p.FileRoute(ctx), online)
			s.fileRoute.history.rank(p2p.FileRoute(ctx), cold)
		}
		return append(online, cold...), len(online)
	}
	ids, connected := hints()
	var refresh func(context.Context) []string
	if retry || len(ids) == 0 || connected < min(node.Peers(), policy.MaxShardCopies) {
		refresh = func(c context.Context) []string {
			// Discovery stores signed hints as each exchange succeeds. Race
			// that bounded refresh against probing the hints already available.
			discovery, stop := context.WithTimeout(c, uploadProbeTimeout)
			defer stop()
			_, _ = node.Discover(discovery)
			fresh, _ := hints()
			return fresh
		}
	}
	probe := func(c context.Context, id string) storageCandidate {
		identity, err := rpc.GetIdentity(c, id)
		if err != nil {
			return storageCandidate{}
		}
		slots, err := rpc.FreeSlots(c, id)
		if err != nil || slots == 0 {
			return storageCandidate{}
		}
		if p2p.FileRoute(c) == "relay" && node.ProbeFileRelay(c, id) != nil {
			return storageCandidate{}
		}
		return storageCandidate{id, identity.Address(), slots}
	}
	return probeUploadPoolMode(ctx, count, s.wallet.Address(), ids, refresh, probe, s.usePuzzle())
}

// Keep a rolling window of probes. A reply immediately frees one worker,
// even if another candidate in the same window is still offline. No caller
// can start a probe for the entire network or count one wallet twice.
func probeUploadPool(parent context.Context, count int, owner string, ids []string,
	refresh func(context.Context) []string, probe func(context.Context, string) storageCandidate,
) ([]storageCandidate, error) {
	return probeUploadPoolMode(parent, count, owner, ids, refresh, probe, false)
}

func probeUploadPoolMode(parent context.Context, count int, owner string, ids []string,
	refresh func(context.Context) []string, probe func(context.Context, string) storageCandidate, puzzle bool,
) ([]storageCandidate, error) {
	ctx, cancel := context.WithCancel(parent)
	var work sync.WaitGroup
	defer func() { cancel(); work.Wait() }()
	var updates chan []string
	if refresh != nil {
		updates = make(chan []string, 1)
		ch := updates
		work.Go(func() { ch <- refresh(ctx) })
	}
	seen := make(map[string]bool)
	found := make([]storageCandidate, 0, policy.MaxUploadHosts)
	answers := make(chan storageCandidate, uploadProbeWorkers)
	active := 0
	var grace, full <-chan time.Time
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for len(ids) > 0 && active < uploadProbeWorkers && len(seen) < uploadProbeBudget {
			id := ids[0]
			ids = ids[1:]
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			active++
			work.Go(func() {
				c, stop := context.WithTimeout(ctx, uploadProbeTimeout)
				defer stop()
				answers <- probe(c, id)
			})
		}
		if active == 0 && (updates == nil || len(seen) >= uploadProbeBudget) {
			return found, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-grace:
			return found, parent.Err()
		case <-full:
			return found, parent.Err()
		case fresh := <-updates:
			updates = nil
			ids = append(fresh, ids...)
		case c := <-answers:
			active--
			if c.slots == 0 || c.address == "" || c.address == owner || c.peerID == "" {
				continue
			}
			// Retain higher-capacity providers if the first ten replies
			// together cannot fit the requested file. Never add two offers
			// from a single wallet together.
			at := slices.IndexFunc(found, func(old storageCandidate) bool { return old.address == c.address })
			if at >= 0 {
				if c.slots <= found[at].slots {
					continue
				}
				found[at] = c
			} else {
				found = append(found, c)
			}
			slices.SortStableFunc(found, func(a, b storageCandidate) int {
				return cmp.Compare(b.slots, a.slots)
			})
			found = found[:min(len(found), policy.MaxUploadHosts)]
			// A provider can hold only one replica of each shard.
			var useful uint64
			for _, h := range found {
				useful += min(h.slots, uint64(count))
			}
			if puzzle {
				// Every responsive peer can take a different piece, even of
				// a small document. The legacy four-copy exit would stop early.
				if len(found) == policy.MaxUploadHosts && useful >= uint64(count) {
					return found, parent.Err()
				}
			} else if useful >= uint64(count)*policy.MaxShardCopies {
				if count == 1 || len(found) == policy.MaxUploadHosts {
					return found, parent.Err()
				}
				// Let other fast respondents share a multi-shard file. Never
				// wait a whole network timeout once four copies fit.
				if full == nil {
					full = time.After(100 * time.Millisecond)
				}
			}
			if grace == nil && useful >= uint64(count) {
				grace = time.After(uploadCopyGrace)
			}
		}
	}
}
