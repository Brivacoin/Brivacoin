package filecrypto

import (
	"bytes"
	"fmt"
	"io"
	"testing"

	"brivacoin.local/ibr/pkg/storage"
)

func TestPuzzleBalancedRoundTrip(t *testing.T) {
	for _, c := range []struct{ size, records int }{
		{0, 1}, {1, 1}, {2, 2}, {103, 10}, {4096, 2}, {PlainChunkSize + 1, 2},
		{PlainChunkSize*2 + 5, 10},
	} {
		t.Run(fmt.Sprintf("%d-bytes-%d-records", c.size, c.records), func(t *testing.T) {
			seed := randomSeed(t)
			src := make([]byte, c.size)
			for i := range src {
				src[i] = byte(i * 13)
			}
			parts := make(map[string][]byte)
			wire := 0
			m, err := EncryptPuzzle(seed, "sample.txt", bytes.NewReader(src), int64(c.size), c.records, func(h string, data []byte) error {
				if len(data) > storage.ShardSize || len(data) < c.size/c.records+16 || len(data) > (c.size+c.records-1)/c.records+16 {
					t.Fatalf("unbalanced part of %d bytes", len(data))
				}
				wire += len(data)
				parts[h] = bytes.Clone(data)
				return nil
			})
			if err != nil || m.Version != PuzzleVersion || len(parts) != c.records || wire != c.size+16*c.records {
				t.Fatalf("layout or lease size mismatch %v, %d records, %d bytes", err, len(parts), wire)
			}
			sealed, err := SealManifest(seed, m)
			if err != nil {
				t.Fatal(err)
			}
			m, err = OpenManifest(seed, sealed)
			if err != nil {
				t.Fatal(err)
			}
			get := func(h string) ([]byte, error) { return parts[h], nil }
			var out bytes.Buffer
			if err = Decrypt(seed, m, get, &out); err != nil || !bytes.Equal(src, out.Bytes()) {
				t.Fatalf("recovery failed %v", err)
			}
			delete(parts, m.Shards[len(m.Shards)-1].Hash)
			if err = Decrypt(seed, m, get, io.Discard); err == nil {
				t.Fatal("missing piece accepted")
			}
			m.Shards[0].Size++
			if err := authenticate(seed, m); err != nil {
				t.Fatal(err)
			}
			if Validate(seed, m) == nil {
				t.Fatal("unbalanced altered length accepted")
			}
		})
	}
}

func TestPuzzleRejectsInvalidLayoutsAndChangedInputs(t *testing.T) {
	for _, c := range []struct {
		bytes   int
		size    int64
		records int
	}{
		{2, 1, 1}, {1, 2, 2}, {1, 0, 1}, {0, 4, 2}, {0, 0, 0}, {2, 2, 3}, {13, 13, 11},
		{0, PlainChunkSize + 1, 1}, {0, -1, 1}, {0, 1, -2}, {0, MaxFileSize + 1, 3},
	} {
		_, err := EncryptPuzzle(randomSeed(t), "tiny.txt", bytes.NewReader(make([]byte, c.bytes)), c.size, c.records, func(string, []byte) error { return nil })
		if err == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
}
