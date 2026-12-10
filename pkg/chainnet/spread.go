package chainnet

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sort"

	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/rewards"
	"github.com/libp2p/go-libp2p/core/peer"
)

func spreadMethod(m string) bool {
	return m == "spread-offers" || m == "spread-plan" || m == "spread-admit" || m == "spread-locations"
}

func (s *Service) handleSpread(r request, host string) response {
	deny := response{Error: "automatic copy unavailable"}
	c := s.Ledger.Config()
	if s.Engine == nil || s.committeeVoter() == nil || !c.IsCommittee() || !c.StorageChoice() || r.RepairIdentity == nil || !r.RepairIdentity.Verify(host, GenesisID(c)) {
		return deny
	}
	address := r.RepairIdentity.Address()
	if r.Method == "spread-offers" {
		return response{SpreadOffers: s.Engine.SpreadOffers(host, address)}
	}
	id := r.RepairLeaseID
	if !canonicalID(id) {
		return deny
	}
	switch r.Method {
	case "spread-plan":
		parts := s.Engine.SpreadPlan(host, address, id, r.StorageOffset)
		if len(parts) > 0 {
			return response{Accepted: id, RepairLocations: parts}
		}
	case "spread-admit":
		if !s.beginCustodyChange() {
			return deny
		}
		defer s.endCustodyChange()
		if !s.authorityEngine() {
			return deny
		}
		a := r.Upload
		if a != nil && a.LeaseID == id && a.Owner == address && s.Engine.AuthorizeSpread(host, address, id, r.StorageOffset, a.Hash, a.Size) == nil {
			return response{Accepted: id}
		}
	case "spread-locations":
		return response{Accepted: id, RepairLocations: s.Engine.SpreadLocations(address, id)}
	}
	return deny
}

type SpreadJob struct {
	ID     string
	Bucket int
	Route  string
	Parts  []rewards.Assignment
	first  string
}

// A free advertisement confers no rights. Ask a quorum for matching
// commitments before transferring even one byte. A new quorum can finish
// partially stored groups identified by a surviving member.
func (s *Service) NextSpread(ctx context.Context, after string) (SpreadJob, bool) {
	c := s.Ledger.Config()
	members := s.committeeMembers(ctx)
	if !c.IsCommittee() || len(members) < c.Quorum() {
		return SpreadJob{}, false
	}
	who := s.localIdentity()
	type choice struct {
		id, route string
		bucket    int
	}
	counts := map[choice]int{}
	first := map[choice]member{}
	claimed := map[choice]bool{}
	for reply := range s.committeeFanout(ctx, members, request{Method: "spread-offers", RepairIdentity: &who}) {
		if reply.err != nil || len(reply.answer.SpreadOffers) > rewards.MaxLeases {
			continue
		}
		seen := map[string]bool{}
		for _, o := range reply.answer.SpreadOffers {
			if !canonicalID(o.ID) || seen[o.ID] {
				continue
			}
			seen[o.ID] = true
			for i := 1; i < policy.MaxUploadHosts; i++ {
				bit := uint16(1 << (i - 1))
				if o.Available&bit == 0 {
					continue
				}
				k := choice{o.ID, o.Route, i}
				counts[k]++
				if m, found := first[k]; !found || reply.target.index < m.index {
					first[k] = reply.target
				}
				if o.Existing&bit != 0 {
					claimed[k] = true
				}
			}
		}
	}
	var choices []choice
	for k, v := range counts {
		if v >= c.Quorum() {
			choices = append(choices, k)
		}
	}
	if len(choices) == 0 {
		return SpreadJob{}, false
	}
	sort.Slice(choices, func(i, j int) bool {
		a, b := choices[i], choices[j]
		if (a.id > after) != (b.id > after) {
			return a.id > after
		}
		if a.id != b.id {
			return a.id < b.id
		}
		if claimed[a] != claimed[b] {
			return claimed[a]
		}
		// Prefer uncontested buckets when another holder is acquiring a seat.
		if counts[a] != counts[b] {
			return counts[a] > counts[b]
		}
		return a.bucket < b.bucket
	})
	k := choices[0]
	req := request{Method: "spread-plan", RepairIdentity: &who, RepairLeaseID: k.id, StorageOffset: k.bucket}
	votes := map[[32]byte]int{}
	lookup, cancel := context.WithCancel(ctx)
	defer cancel()
	for reply := range s.committeeFanout(lookup, members, req) {
		a := reply.answer
		if reply.err != nil || a.Accepted != k.id || len(a.RepairLocations) == 0 || len(a.RepairLocations) > rewards.MaxAssignments {
			continue
		}
		raw, _ := json.Marshal(a.RepairLocations)
		digest := sha256.Sum256(raw)
		votes[digest]++
		if votes[digest] >= c.Quorum() {
			j := SpreadJob{ID: k.id, Bucket: k.bucket, Route: k.route, Parts: a.RepairLocations}
			if !claimed[k] {
				j.first = first[k].id
			}
			return j, true
		}
	}
	return SpreadJob{ID: k.id}, false
}

// Keep the destination-local mutation lock across quorum authorization and
// vault write, as for ordinary upload admission. Network callers cannot
// inject an automatic-copy context into the upload stream.
type spreadContext struct{}

func (s *Service) StoreSpread(ctx context.Context, j SpreadJob, data []byte) error {
	return s.Node.StoreRepair(context.WithValue(ctx, spreadContext{}, j), s.Node.ID(), j.ID, data)
}
func (s *Service) admitSpread(ctx context.Context, job SpreadJob, id, hash string, size uint32) error {
	i := s.localIdentity()
	r := request{Method: "spread-admit", RepairIdentity: &i, RepairLeaseID: id, StorageOffset: job.Bucket, Upload: &UploadAdmission{Owner: i.Address(), LeaseID: id, Hash: hash, Size: size}}
	// Concurrent newcomers who saw the same free bucket contend at the
	// same first voter. Losing that race is a reason to refresh the offers,
	// not to leave conflicting votes on every other validator. The first
	// vote does not substitute for fresh approval by a full quorum.
	if job.first != "" {
		a, err := s.call(ctx, job.first, r)
		if err != nil || a.Accepted != id {
			return errors.New("automatic copy offer changed")
		}
	}
	return s.storageQuorum(ctx, r, id)
}

// Include hints from a surviving voter even if a previously approving
// majority is now disconnected. The original catalog remains authoritative.
func (s *Service) SpreadLocations(ctx context.Context, id string) []rewards.Assignment {
	if !canonicalID(id) || !s.Ledger.Config().IsCommittee() {
		return nil
	}
	i := s.localIdentity()
	req := request{Method: "spread-locations", RepairIdentity: &i, RepairLeaseID: id}
	seen := map[string]bool{}
	var out []rewards.Assignment
	for reply := range s.committeeFanout(ctx, s.committeeMembers(ctx), req) {
		if reply.err != nil || reply.answer.Accepted != id || len(reply.answer.RepairLocations) > rewards.MaxAssignments {
			continue
		}
		for _, a := range reply.answer.RepairLocations {
			if _, err := peer.Decode(a.PeerID); err != nil || a.PeerID == s.Node.ID() || !canonicalID(a.Hash) {
				continue
			}
			key := a.PeerID + "/" + a.Hash
			if seen[key] || len(out) >= rewards.MaxAssignments {
				continue
			}
			seen[key] = true
			out = append(out, rewards.Assignment{Hash: a.Hash, PeerID: a.PeerID})
		}
	}
	return out
}
