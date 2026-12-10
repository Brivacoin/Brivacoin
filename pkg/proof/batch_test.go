package proof

import (
	"bytes"
	"reflect"
	"testing"
)

func TestBatchOpenings(t *testing.T) {
	for _, size := range []int{1, LeafSize*4 + 3, MaxShardBytes} {
		data := bytes.Repeat([]byte{0xab}, size)
		root := MerkleRoot(data)
		last := uint32((size - 1) / LeafSize)
		indices := []uint32{last, 0, last / 2, last}
		openings, err := BuildBatch(data, indices)
		if err != nil || len(openings) != len(indices) {
			t.Fatalf("build %d bytes: %v", size, err)
		}
		for i, p := range openings {
			single, err := Build(data, indices[i])
			if err != nil || !reflect.DeepEqual(p, single) || !Verify(root, p) {
				t.Fatalf("wrong opening %d for %d bytes", i, size)
			}
		}
		openings[0].Leaf[0] ^= 1
		if !Verify(root, openings[3]) {
			t.Fatal("duplicate indices shared mutable leaf bytes")
		}
		for _, invalid := range [][]uint32{nil, make([]uint32, MaxBatch+1), {0, last + 1}} {
			if _, err = BuildBatch(data, invalid); err == nil {
				t.Fatal("invalid batch accepted")
			}
		}
	}
}

func BenchmarkFourProofs(b *testing.B) {
	data := make([]byte, MaxShardBytes)
	indices := []uint32{0, 3, 500, 1023}
	b.Run("separate", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			for _, index := range indices {
				if _, err := Build(data, index); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
	b.Run("batch", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, err := BuildBatch(data, indices); err != nil {
				b.Fatal(err)
			}
		}
	})
}
