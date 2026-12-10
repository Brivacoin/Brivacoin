package proof

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestProofEveryLeafAndPartialLeaf(t *testing.T) {
	for _, size := range []int{1, LeafSize, LeafSize + 1, 3*LeafSize + 37, MaxShardBytes} {
		data := bytes.Repeat([]byte{0x53}, size)
		root := MerkleRoot(data)
		count := uint32((size + LeafSize - 1) / LeafSize)
		for i := uint32(0); i < count; i++ {
			if count > 16 && i != 0 && i != count/2 && i != count-1 {
				continue
			}
			p, err := Build(data, i)
			if err != nil {
				t.Fatal(err)
			}
			if !Verify(root, p) {
				t.Fatalf("valid proof rejected size=%d leaf=%d", size, i)
			}
		}
	}
}

func TestTamperedProofRejected(t *testing.T) {
	data := bytes.Repeat([]byte{0x53}, 2*LeafSize+17)
	root := MerkleRoot(data)
	original, err := Build(data, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"leaf", "index", "length", "count", "sibling", "extra", "missing", "longleaf"} {
		t.Run(field, func(t *testing.T) {
			p := original
			p.Leaf = append([]byte(nil), original.Leaf...)
			p.Siblings = append([]string(nil), original.Siblings...)
			switch field {
			case "leaf":
				p.Leaf[0] ^= 1
			case "index":
				p.Index = 1
			case "length":
				p.TotalBytes--
			case "count":
				p.TotalLeaves++
			case "sibling":
				p.Siblings[0] = hex.EncodeToString(make([]byte, 32))
			case "extra":
				p.Siblings = append(p.Siblings, p.Siblings[0])
			case "missing":
				p.Siblings = p.Siblings[:1]
			case "longleaf":
				p.Leaf = make([]byte, LeafSize+1)
			}
			if Verify(root, p) {
				t.Fatal("modified proof accepted")
			}
		})
	}
}

func TestProofLimitsAndDomainSeparation(t *testing.T) {
	if MerkleRoot(nil) != "" || MerkleRoot(make([]byte, MaxShardBytes+1)) != "" {
		t.Fatal("invalid Merkle input accepted")
	}
	if _, err := Build([]byte{1}, 1); err == nil {
		t.Fatal("out-of-bounds index accepted")
	}
	p, err := Build([]byte{1}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if Verify("../../anything", p) {
		t.Fatal("invalid root accepted")
	}
	if Verify(MerkleRoot([]byte{1, 0}), p) {
		t.Fatal("proof not bound to exact byte count")
	}
	p.TotalBytes = ^uint32(0)
	p.TotalLeaves = ^uint32(0)
	if Verify(hex.EncodeToString(make([]byte, 32)), p) {
		t.Fatal("oversized proof accepted")
	}
}

func FuzzVerifyNeverPanics(f *testing.F) {
	f.Add([]byte("small shard"), uint32(0), uint32(1))
	f.Fuzz(func(t *testing.T, leaf []byte, index, total uint32) {
		if len(leaf) > 2*LeafSize {
			return
		}
		_ = Verify(hex.EncodeToString(make([]byte, 32)), Proof{Index: index, Leaf: leaf, TotalBytes: total, TotalLeaves: total})
	})
}
