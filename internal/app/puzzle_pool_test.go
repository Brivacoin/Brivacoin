package app

import (
	"context"
	"fmt"
	"testing"

	"brivacoin.local/ibr/pkg/policy"
)

func TestPuzzlePoolTinyFileUsesTenDistinctWallets(t *testing.T) {
	ids := []string{"self", "again", "full"}
	for i := 0; i < 16; i++ {
		ids = append(ids, fmt.Sprint(i))
	}
	hosts, err := probeUploadPoolMode(context.Background(), 1, "wallet", ids, nil,
		func(ctx context.Context, id string) storageCandidate {
			switch id {
			case "self":
				return storageCandidate{id, "wallet", 10}
			case "again":
				return storageCandidate{id, "0", 10}
			case "full":
				return storageCandidate{id, id, 0}
			}
			return storageCandidate{id, id, 10}
		}, true)
	if err != nil || len(hosts) != policy.MaxUploadHosts {
		t.Fatalf("wanted ten eligible hosts, got %+v %v", hosts, err)
	}
	seen := map[string]bool{"wallet": true}
	for _, h := range hosts {
		if seen[h.address] || h.slots == 0 {
			t.Fatal("ineligible candidate", h)
		}
		seen[h.address] = true
	}
}
