package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/filecrypto"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/proof"
)

func TestPuzzleRankingMatchesRouteAndPreservesUnknowns(t *testing.T) {
	var h hostPerformance
	h.note("tor", "slow", 1<<20, p2p.ShardTiming{Receipt: 3 * time.Second}, nil)
	h.note("tor", "fast", 1<<20, p2p.ShardTiming{Receipt: time.Millisecond}, nil)
	h.note("tor", "failed", 1<<20, p2p.ShardTiming{}, errors.New("offline"))
	ids := []string{"slow", "new-B", "failed", "new-A", "fast"}
	original := slices.Clone(ids)
	h.rank("direct", ids)
	if !slices.Equal(original, ids) {
		t.Fatal("cross-route ranking")
	}
	h.rank("tor", ids)
	if !slices.Equal(ids, []string{"fast", "new-B", "new-A", "slow", "failed"}) {
		t.Fatal(ids)
	}
}

func TestPuzzleStagingSpaceAndCommitmentOrder(t *testing.T) {
	s := &Service{}
	stage := t.TempDir()
	if _, err := s.fileRoute.staging.reserve(stage, ^uint64(0)); err == nil {
		t.Fatal("impossible reservation accepted")
	}
	src := bytes.Repeat([]byte("file"), filecrypto.PlainChunkSize/2+3)
	q := fileQuote{Quote: Quote{Name: "sample.txt", Size: int64(len(src))}}
	candidates := []storageCandidate{{"a", "aa", 8}, {"b", "bb", 8}, {"c", "cc", 8}}
	plan, n, err := policy.RecoveryPlan(q.Size, filecrypto.PlainChunkSize, []uint64{8, 8, 8})
	if err != nil || len(plan) != 6 {
		t.Fatal("two stripes expected", err)
	}
	m, assignments, placements, err := s.prepareCiphertext(t.Context(), make([]byte, 64), q, bytes.NewReader(src), stage, candidates, plan, true, n)
	if err != nil {
		t.Fatal(err)
	}
	var total uint64
	for i, a := range assignments {
		b, err := os.ReadFile(filepath.Join(stage, a.Hash))
		if err != nil || proof.MerkleRoot(b) != a.Root || m.Shards[i].Hash != a.Hash || placements[i].Hash != a.Hash {
			t.Fatal("commitment mismatch", err)
		}
		total += uint64(len(b))
	}
	if total != stageBytes(q.Size, len(plan), n) || s.fileRoute.staging.pending != 0 {
		t.Fatal("stage size or reservation mismatch")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, _, err := s.prepareCiphertext(ctx, make([]byte, 64), q, bytes.NewReader(src), stage, candidates, plan, true, n); err == nil || s.fileRoute.staging.pending != 0 {
		t.Fatal("cancellation leaked staging budget")
	}
}
