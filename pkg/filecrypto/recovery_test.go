package filecrypto

import (
	"brivacoin.local/ibr/pkg/policy"
	"bytes"
	"context"
	"errors"
	"io"
	"math/bits"
	"testing"
)

// Exercise every possible threshold subset (including non-contiguous losses)
// for all supported layouts. Deliberately avoid evenly dividing the input.
func TestPuzzleRecoveryEveryThresholdSubset(t *testing.T) {
	for hosts := 3; hosts <= 10; hosts++ {
		k := policy.RecoveryData(hosts)
		src := bytes.Repeat([]byte("doc"), 137)
		seed := randomSeed(t)
		parts := map[string][]byte{}
		m, err := EncryptRecovery(seed, "file", bytes.NewReader(src), int64(len(src)), hosts, func(hash string, b []byte) error { parts[hash] = bytes.Clone(b); return nil })
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := SealManifest(seed, m)
		if err != nil {
			t.Fatal(err)
		}
		m, err = OpenManifest(seed, sealed)
		if err != nil {
			t.Fatal(err)
		}
		indexes := map[string]int{}
		for i, s := range m.Shards {
			indexes[s.Hash] = i
		}
		for mask := 1; mask < 1<<hosts; mask++ {
			if bits.OnesCount(uint(mask)) != k {
				continue
			}
			var out bytes.Buffer
			err := Decrypt(seed, m, func(h string) ([]byte, error) {
				if mask&(1<<indexes[h]) == 0 {
					return nil, errors.New("offline")
				}
				return parts[h], nil
			}, &out)
			if err != nil || !bytes.Equal(out.Bytes(), src) {
				t.Fatalf("%d hosts, mask %b: %v", hosts, mask, err)
			}
		}
		// A corrupt piece cannot be counted towards the threshold.
		bad := bytes.Clone(parts[m.Shards[0].Hash])
		bad[0] ^= 1
		if err := Decrypt(seed, m, func(h string) ([]byte, error) {
			if indexes[h] == 0 {
				return bad, nil
			}
			if indexes[h] >= k {
				return nil, errors.New("offline")
			}
			return parts[h], nil
		}, io.Discard); err == nil {
			t.Fatal("accepted too few valid pieces")
		}
		m.RecoveryHosts = 1
		if Validate(seed, m) == nil {
			t.Fatal("tampered layout accepted")
		}
	}
}

func TestPuzzleRecoveryParallelStripes(t *testing.T) {
	src := bytes.Repeat([]byte("xyz"), 2*PlainChunkSize/3+7)
	seed := randomSeed(t)
	parts := map[string][]byte{}
	m, err := EncryptRecovery(seed, "multi", bytes.NewReader(src), int64(len(src)), 3, func(hash string, b []byte) error { parts[hash] = bytes.Clone(b); return nil })
	if err != nil || len(m.Shards) != 6 {
		t.Fatal("expected two stripes", err)
	}
	var out bytes.Buffer
	err = DecryptRecovery(t.Context(), seed, m, func(ctx context.Context, sh Shard) ([]byte, error) {
		if sh == m.Shards[0] || sh == m.Shards[4] {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return parts[sh.Hash], nil
	}, &out)
	if err != nil || !bytes.Equal(out.Bytes(), src) {
		t.Fatal("failed recovery after missing host changed", err)
	}
}
