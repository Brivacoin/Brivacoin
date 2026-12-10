package rewards

import (
	"fmt"
	"sort"
	"testing"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
)

func TestSpreadBoundedAssignments(t *testing.T) {
	for primaries := 1; primaries <= policy.MaxUploadHosts; primaries++ {
		for pieces := primaries; pieces <= 50; pieces++ {
			l := Lease{SpreadRoute: "auto"}
			for i := 0; i < pieces; i++ {
				l.Assignments = append(l.Assignments, Assignment{PeerID: fmt.Sprint(i % primaries), Hash: fmt.Sprint(i)})
			}
			seats := l.SpreadBuckets()
			if seats+primaries > policy.MaxUploadHosts || pieces >= 3 && seats+primaries != policy.MaxUploadHosts {
				t.Fatal("invalid target", primaries, pieces, seats)
			}
			copies := map[string]int{}
			for j := 1; j <= seats; j++ {
				group := l.spreadParts(j)
				if len(group) == 0 || pieces > 1 && len(group) >= pieces {
					t.Fatal("unexpected bucket size", primaries, pieces, j, len(group))
				}
				for _, a := range group {
					copies[a.Hash]++
					if copies[a.Hash] >= policy.MaxShardCopies {
						t.Fatal("excessive shard copies", primaries, pieces, j)
					}
				}
			}
			if seats >= 2 && len(copies) != pieces {
				t.Fatal("missing spare piece", primaries, pieces)
			}
			if len(l.spreadParts(seats+1)) != 0 || len(l.spreadParts(0)) != 0 {
				t.Fatal("accepted malformed bucket")
			}
		}
	}
}
func TestSpreadSignedTermsAndHostIdentity(t *testing.T) {
	f := newRewardFixture(t)
	owner := f.hosts[3].wallet
	l := f.lease(t, owner, 20, f.hosts[:1])
	c := ledger.Config{EconomyVersion: policy.HourlyDualVersion, ChainID: policy.PublicBetaPrefix + "distribution", CommitteeAddresses: []string{f.hosts[0].wallet.Address(), f.hosts[1].wallet.Address(), f.hosts[2].wallet.Address()}}
	sort.Strings(c.CommitteeAddresses)
	l.ChainID = ""
	l.GenesisID = ""
	l.EndSlot = c.LeaseEndForTerm(0, false)
	if err := l.Sign(c, owner); err != nil || l.SpreadBuckets() != 0 {
		t.Fatal("legacy contract changed", err)
	}
	old := l.ID
	l.SpreadRoute = "tor"
	if l.Verify(c) == nil {
		t.Fatal("unsigned redistribution allowed")
	}
	if err := l.Sign(c, owner); err != nil || l.ID == old {
		t.Fatal("new authorization not bound to payment", err)
	}
	x := leaseEntry{Lease: l}
	h := f.hosts[1]
	a, b := h.peer, h.wallet.Address()
	if x.spreadOffer(a, owner.Address()).Available != 0 || x.spreadOffer(f.hosts[0].peer, b).Available != 0 {
		t.Fatal("self placement allowed")
	}
	if x.spreadOffer(a, b).Available != 7 {
		t.Fatal("one piece must have at most three extra copies")
	}
	x.SpreadSeats = []spreadSeat{{1, a, b}}
	if x.validSpreadSeats() {
		t.Fatal("accepted persisted copy without cleanup reference")
	}
	x.RepairHistory = []Assignment{{PeerID: a, Hash: l.Assignments[0].Hash}}
	if !x.validSpreadSeats() {
		t.Fatal("valid grant failed reload checks")
	}
	duplicate := x
	duplicate.SpreadSeats = append(duplicate.SpreadSeats, spreadSeat{2, a, b})
	if duplicate.validSpreadSeats() {
		t.Fatal("allowed second grant for same provider on restart")
	}
	if x.spreadOffer(a, b).Available != 1 || x.spreadOffer(a, f.hosts[2].wallet.Address()).Available != 0 || x.spreadOffer(f.hosts[2].peer, b).Available != 0 || x.spreadOffer(f.hosts[2].peer, f.hosts[2].wallet.Address()).Available != 6 {
		t.Fatal("changed identity or scheduled second copy")
	}
	l.SpreadRoute = "direct"
	if l.Sign(c, owner) == nil {
		t.Fatal("retired file route accepted")
	}
	l.SpreadRoute = "relay"
	l.Revision = 1
	if l.Sign(c, owner) == nil {
		t.Fatal("distribution authorized via revision")
	}
}
