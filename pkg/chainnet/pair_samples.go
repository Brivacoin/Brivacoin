package chainnet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/wallet"
)

// Each host signs a challenge-bound local readiness check. All validators
// check these host signatures and countersign the exact sample set. A
// proposal carries that set once, not once per validator. No foreign files,
// page contents or secret keys are part of the evidence.
type vaultSample struct {
	Peer      string `json:"peer"`
	Host      []byte `json:"host"`
	Bytes     uint64 `json:"bytes"`
	Digest    []byte `json:"digest"`
	Signature []byte `json:"signature"`
}
type sampleSet struct {
	Nonce       []byte        `json:"nonce"`
	Coordinator []byte        `json:"coordinator"`
	Samples     []vaultSample `json:"samples,omitempty"`
}

func (p vaultSample) address() string { return wallet.AddressFromPublicKey(p.Host) }
func (set sampleSet) challenge(genesis, parent, peer string, slot uint64) [32]byte {
	body, _ := json.Marshal(struct {
		Genesis, Parent, Peer string
		Slot                  uint64
		Coordinator, Nonce    []byte
	}{genesis, parent, peer, slot, set.Coordinator, set.Nonce})
	return sha256.Sum256(append([]byte("IBR/pair/v1/challenge\x00"), body...))
}
func (p vaultSample) payload(challenge [32]byte) []byte {
	p.Signature = nil
	body, _ := json.Marshal(p)
	return append(append([]byte("IBR/pair/v1/host\x00"), challenge[:]...), body...)
}
func (p vaultSample) valid(challenge [32]byte) bool {
	return len(p.Peer) > 0 && len(p.Peer) <= 128 && len(p.Host) == ed25519.PublicKeySize && p.Bytes >= ledger.MinimumPairBytes && eligibleCapacity(p.Bytes) && len(p.Digest) == sha256.Size && ed25519.Verify(p.Host, p.payload(challenge), p.Signature)
}
func (set *sampleSet) commitment() string {
	raw, _ := json.Marshal(set)
	digest := sha256.Sum256(append([]byte("IBR/pair/v1/samples\x00"), raw...))
	return hex.EncodeToString(digest[:])
}
func (set *sampleSet) valid(cfg ledger.Config, parent string, slot uint64) bool {
	if set == nil || !cfg.PairNetwork() || len(set.Samples) > ledger.MaxHostWeights || len(set.Nonce) != 32 {
		return false
	}
	if _, ok := cfg.CommitteeIndex(set.Coordinator); !ok {
		return false
	}
	genesis := GenesisID(cfg)
	peers := make(map[string]bool)
	last := ""
	for _, p := range set.Samples {
		if peers[p.Peer] || !p.valid(set.challenge(genesis, parent, p.Peer, slot)) || p.address() <= last {
			return false
		}
		peers[p.Peer] = true
		last = p.address()
	}
	return true
}

// Only a live validator on the matching authenticated transport can ask for
// a disk read. The signature is bound to the chain, tip, round and peer ID.
func (s *Service) answerSample(req request, remote string) response {
	cfg := s.Ledger.Config()
	if !cfg.PairNetwork() || len(req.SampleNonce) != 32 || req.Organizer == nil || !req.Organizer.Verify(remote, GenesisID(cfg)) {
		return response{Error: "invalid reservation challenge"}
	}
	if _, ok := cfg.CommitteeIndex(req.Organizer.PublicKey); !ok || !s.capacityWindow(req.CapacitySlot, req.ParentHash) || s.Ledger.Banned(s.wallet.Address()) {
		return response{Error: "reservation challenge outside current round"}
	}
	set := sampleSet{Nonce: req.SampleNonce, Coordinator: req.Organizer.PublicKey}
	p := vaultSample{Peer: s.Node.ID(), Host: s.wallet.PublicKey()}
	ch := set.challenge(GenesisID(cfg), req.ParentHash, p.Peer, req.CapacitySlot)
	p.Bytes, p.Digest = s.Node.SampleReservation(ch)
	if p.Bytes < ledger.MinimumPairBytes || !eligibleCapacity(p.Bytes) {
		return response{Error: "no eligible reservation"}
	}
	p.Signature = s.wallet.Sign(p.payload(ch))
	return response{Sample: &p}
}
func (s *Service) collectPairSamples(ctx context.Context, slot uint64, parent string, org Identity) *sampleSet {
	set := &sampleSet{Nonce: make([]byte, 32), Coordinator: org.PublicKey}
	rand.Read(set.Nonce)
	req := request{Method: "committee-sample", ParentHash: parent, CapacitySlot: slot, SampleNonce: set.Nonce, Organizer: &org}
	peers := s.Node.Host().Network().Peers()
	targets := make([]member, 0, len(peers)+1)
	targets = append(targets, member{id: s.Node.ID()})
	for _, peer := range peers {
		targets = append(targets, member{id: peer.String()})
	}
	// Poll the local vault first, then rotate remote order between slots. A
	// stalled peer must not starve every host behind the first busy batch.
	remote := targets[1:]
	sort.Slice(remote, func(i, j int) bool { return remote[i].id < remote[j].id })
	if len(remote) > 0 {
		offset := int(slot % uint64(len(remote)))
		ordered := make([]member, 1, min(len(targets), ledger.MaxHostWeights))
		ordered[0] = targets[0]
		for i := 0; i < len(remote) && len(ordered) < ledger.MaxHostWeights; i++ {
			ordered = append(ordered, remote[(i+offset)%len(remote)])
		}
		targets = ordered
	}
	poll, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	found := map[string]vaultSample{}
	jobs := make(chan member, len(targets))
	for _, m := range targets {
		jobs <- m
	}
	close(jobs)
	var workers sync.WaitGroup
	replies := make(chan vaultSample, len(targets))
	for range min(32, len(targets)) {
		workers.Go(func() {
			for m := range jobs {
				if poll.Err() != nil {
					return
				}
				answer, err := s.call(poll, m.id, req)
				p := answer.Sample
				if err != nil || p == nil || p.Peer != m.id || !p.valid(set.challenge(org.Genesis, parent, p.Peer, slot)) || s.Ledger.Banned(p.address()) {
					continue
				}
				replies <- *p
			}
		})
	}
	workers.Wait()
	close(replies)
	for p := range replies {
		a := p.address()
		if old, ok := found[a]; !ok || p.Peer < old.Peer {
			found[a] = p
		}
	}
	for _, p := range found {
		set.Samples = append(set.Samples, p)
	}
	sort.Slice(set.Samples, func(i, j int) bool { return set.Samples[i].address() < set.Samples[j].address() })
	return set
}
func (s *Service) checkPairSamples(set *sampleSet, cfg ledger.Config, parent string, slot uint64) bool {
	if !set.valid(cfg, parent, slot) {
		return false
	}
	for _, p := range set.Samples {
		if s.Ledger.Banned(p.address()) {
			return false
		}
		if p.Peer == s.Node.ID() && (!bytes.Equal(p.Host, s.wallet.PublicKey()) || p.Bytes != s.Node.LocalReservedBytes()) {
			return false
		}
	}
	return true
}

// Count only fees and paid bytes supported by a majority of distinct
// authenticated reports. Tip/slot and duplicate seats are checked by caller.
// A voter independently verifies each resulting fee and paid weight locally.
func pairCapacity(cfg ledger.Config, reports []capacityReport) ([]string, []ledger.HostWeight, []ledger.HostWeight) {
	q := cfg.Quorum()
	if len(reports) < q || q < 2 || reports[0].Set == nil {
		return nil, nil, nil
	}
	votes := map[string]int{}
	hosted := map[string][]uint64{}
	for _, r := range reports {
		for _, id := range r.Ready {
			votes[id]++
		}
		for _, h := range r.External {
			hosted[h.Address] = append(hosted[h.Address], h.Bytes)
		}
	}
	var ids []string
	for id, n := range votes {
		if n >= q {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	var reserved, occupied []ledger.HostWeight
	for _, p := range reports[0].Set.Samples {
		a := p.address()
		reserved = append(reserved, ledger.HostWeight{Address: a, Bytes: p.Bytes})
		if sizes := hosted[a]; len(sizes) >= q {
			sort.Slice(sizes, func(i, j int) bool { return sizes[i] > sizes[j] })
			if sizes[q-1] <= p.Bytes {
				occupied = append(occupied, ledger.HostWeight{Address: a, Bytes: sizes[q-1]})
			}
		}
	}
	return ids, reserved, occupied
}
