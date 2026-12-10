package rewards

import (
	"errors"
	"slices"
	"sort"

	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
	"github.com/libp2p/go-libp2p/core/peer"
)

// A bucket names a fixed subset of the original encrypted records. A validator
// records at most one (peer, wallet) for each bucket. Any two admitting quorums
// intersect, so two peers cannot both acquire a bucket, even across a restart.
// Buckets only add recovery copies. They do not confer payment or signing rights.
type spreadSeat struct {
	Bucket  int    `json:"bucket"`
	Host    string `json:"host"`
	Address string `json:"address"`
}

type SpreadOffer struct {
	ID        string `json:"id"`
	Route     string `json:"route"`
	Available uint16 `json:"available"`
	Existing  uint16 `json:"existing,omitempty"`
}

func (l Lease) checkSpread() error {
	if l.SpreadRoute == "" {
		return nil
	}
	if (l.SpreadRoute != "auto" && l.SpreadRoute != "tor" && l.SpreadRoute != "relay") || l.AutoRepair || l.Revision != 0 || len(l.StandbyPeers) != 0 {
		return errors.New("invalid automatic distribution policy")
	}
	seen := map[string]bool{}
	for _, a := range l.Assignments {
		if seen[a.Hash] || a.Address == l.Owner() {
			return errors.New("distribution requires one remote primary for each encrypted piece")
		}
		seen[a.Hash] = true
	}
	return nil
}

func (l Lease) SpreadBuckets() int {
	if l.SpreadRoute == "" {
		return 0
	}
	hosts := map[string]bool{}
	for _, a := range l.Assignments {
		hosts[a.PeerID] = true
	}
	return max(0, min(policy.MaxUploadHosts-len(hosts), len(l.Assignments)*(policy.MaxShardCopies-1)))
}

// Only a bounded group of ciphertext commitments is exposed to the requesting
// host. In particular, a tenth host never takes all nine primary hosts' parts.
func (l Lease) spreadParts(bucket int) []Assignment {
	n := l.SpreadBuckets()
	if bucket < 1 || bucket > n {
		return nil
	}
	var parts []Assignment
	for i := (bucket - 1) % len(l.Assignments); i < len(l.Assignments); i += max(2, n) {
		a := l.Assignments[i]
		parts = append(parts, Assignment{PeerID: a.PeerID, Hash: a.Hash, Root: a.Root, Size: a.Size})
	}
	return parts
}

// Before reopening a coordinator, reject inconsistent grants or missing
// cleanup references. Rebuild the same admission checks in grant order.
func (x *leaseEntry) validSpreadSeats() bool {
	if len(x.SpreadSeats) == 0 {
		return true
	}
	if len(x.SpreadSeats) > x.Lease.SpreadBuckets() || x.TrustedBootstrap || x.Original != nil {
		return false
	}
	known := map[[2]string]bool{}
	for _, a := range x.RepairHistory {
		known[[2]string{a.PeerID, a.Hash}] = true
	}
	prev := leaseEntry{Lease: x.Lease}
	for i, s := range x.SpreadSeats {
		if s.Bucket < 1 || s.Bucket > x.Lease.SpreadBuckets() || !wallet.ValidateAddress(s.Address) {
			return false
		}
		if _, e := peer.Decode(s.Host); e != nil {
			return false
		}
		prev.SpreadSeats = x.SpreadSeats[:i]
		if o := prev.spreadOffer(s.Host, s.Address); o.Available&(1<<(s.Bucket-1)) == 0 || o.Existing != 0 {
			return false
		}
		for _, a := range x.Lease.spreadParts(s.Bucket) {
			if !known[[2]string{s.Host, a.Hash}] {
				return false
			}
		}
	}
	return true
}

func (e *Engine) spreadLive(x *leaseEntry) bool {
	l := x.Lease
	if !e.activeSigner() || e.cfg.Ledger.Banned(l.Owner()) || e.fatal != nil || l.SpreadRoute == "" || x.TrustedBootstrap || x.Original != nil || l.Revision != 0 || !e.cfg.Ledger.Config().IsCommittee() {
		return false
	}
	now := e.currentSlot()
	return l.StartSlot <= now && l.EndSlot > now && e.paidContract(l.ID, l.Owner())
}

func (x *leaseEntry) spreadOffer(host, address string) SpreadOffer {
	l := x.Lease
	o := SpreadOffer{ID: l.ID, Route: l.SpreadRoute}
	if host == "" || l.Owner() == address {
		return o
	}
	for _, a := range l.Assignments {
		if a.PeerID == host || a.Address == address {
			return o
		}
	}
	o.Available = (1 << l.SpreadBuckets()) - 1
	for _, s := range x.SpreadSeats {
		if s.Bucket < 1 || s.Bucket >= policy.MaxUploadHosts {
			return SpreadOffer{}
		}
		bit := uint16(1 << (s.Bucket - 1))
		if s.Host == host || s.Address == address {
			o.Available = 0
			if s.Host == host && s.Address == address {
				o.Available = bit
				o.Existing = bit
			}
			return o
		}
		o.Available &^= bit
	}
	return o
}

func (e *Engine) SpreadOffers(host, address string) []SpreadOffer {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cfg.Ledger.Banned(address) {
		return nil
	}
	var out []SpreadOffer
	for i := range e.state.Leases {
		x := &e.state.Leases[i]
		if e.spreadLive(x) {
			if o := x.spreadOffer(host, address); o.Available != 0 {
				out = append(out, o)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (e *Engine) spreadEntry(host, address, id string, bucket int) *leaseEntry {
	if e.cfg.Ledger.Banned(address) || bucket < 1 || bucket >= policy.MaxUploadHosts || !wallet.ValidateAddress(address) {
		return nil
	}
	if _, err := peer.Decode(host); err != nil {
		return nil
	}
	for i := range e.state.Leases {
		x := &e.state.Leases[i]
		if x.Lease.ID == id && e.spreadLive(x) && x.spreadOffer(host, address).Available&(1<<(bucket-1)) != 0 {
			return x
		}
	}
	return nil
}

func (e *Engine) SpreadPlan(host, address, id string, bucket int) []Assignment {
	e.mu.Lock()
	defer e.mu.Unlock()
	if x := e.spreadEntry(host, address, id, bucket); x != nil {
		return x.Lease.spreadParts(bucket)
	}
	return nil
}

// Save every possible cleanup reference before admitting the first write.
// Later writes recheck the funded term and revocation under the engine lock.
// A lost receipt, a crash, or revocation during a transfer cannot add a fee.
func (e *Engine) AuthorizeSpread(host, address, id string, bucket int, hash string, size uint32) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	x := e.spreadEntry(host, address, id, bucket)
	if x == nil {
		return errors.New("unavailable distribution bucket")
	}
	parts := x.Lease.spreadParts(bucket)
	if !slices.ContainsFunc(parts, func(a Assignment) bool { return a.Hash == hash && a.Size == size }) {
		return errors.New("piece outside distribution bucket")
	}
	if x.spreadOffer(host, address).Existing != 0 {
		return nil
	}
	seats, history := x.SpreadSeats, x.RepairHistory
	for i := range parts {
		parts[i].PeerID = host
	}
	next := mergeLocations(history, parts)
	if len(next)+len(x.Lease.Assignments) > MaxAssignments {
		return errors.New("distribution custody limit")
	}
	x.RepairHistory = next
	x.SpreadSeats = append(slices.Clone(seats), spreadSeat{bucket, host, address})
	if err := e.save(); err != nil {
		x.RepairHistory = history
		x.SpreadSeats = seats
		return err
	}
	return nil
}

// Hints can be stale or incomplete. Only the owner may look them up, and the
// client always verifies downloaded bytes against the original signed manifest.
func (e *Engine) SpreadLocations(owner, id string) []Assignment {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.state.Leases {
		x := &e.state.Leases[i]
		if x.Lease.ID == id && x.Lease.Owner() == owner && e.spreadLive(x) {
			return slices.Clone(x.RepairHistory)
		}
	}
	return nil
}
