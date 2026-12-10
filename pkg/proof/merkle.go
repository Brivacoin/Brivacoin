// Package proof implements bounded Merkle inclusion proofs over ciphertext.
// A proof establishes possession of a sampled leaf against a PREVIOUSLY trusted
// root. It does not establish unique physical capacity, uptime, or consensus.
package proof

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/bits"
)

const (
	LeafSize      = 4096
	MaxShardBytes = 4 * 1024 * 1024
	MaxBatch      = 4
)

type Proof struct {
	Index       uint32   `json:"index"`
	Leaf        []byte   `json:"leaf"`
	Siblings    []string `json:"siblings"`
	TotalLeaves uint32   `json:"totalLeaves"`
	TotalBytes  uint32   `json:"totalBytes"`
}

func hashLeaf(index, total uint32, data []byte) [32]byte {
	b := make([]byte, 13+len(data))
	b[0] = 0
	binary.BigEndian.PutUint32(b[1:5], index)
	binary.BigEndian.PutUint32(b[5:9], total)
	binary.BigEndian.PutUint32(b[9:13], uint32(len(data)))
	copy(b[13:], data)
	return sha256.Sum256(b)
}

func hashParent(a, b [32]byte) [32]byte {
	var in [65]byte
	in[0] = 1
	copy(in[1:33], a[:])
	copy(in[33:], b[:])
	return sha256.Sum256(in[:])
}

func wrapRoot(tree [32]byte, total, count uint32) [32]byte {
	var in [41]byte
	in[0] = 2
	binary.BigEndian.PutUint32(in[1:5], total)
	binary.BigEndian.PutUint32(in[5:9], count)
	copy(in[9:], tree[:])
	return sha256.Sum256(in[:])
}

func leaves(data []byte) ([][32]byte, error) {
	if len(data) == 0 || len(data) > MaxShardBytes {
		return nil, errors.New("proof data must contain 1 through 4 MiB bytes")
	}
	n := (len(data) + LeafSize - 1) / LeafSize
	nodes := make([][32]byte, n)
	for i := range nodes {
		start := i * LeafSize
		end := start + LeafSize
		if end > len(data) {
			end = len(data)
		}
		nodes[i] = hashLeaf(uint32(i), uint32(len(data)), data[start:end])
	}
	return nodes, nil
}

func nextLevel(nodes [][32]byte) [][32]byte {
	next := make([][32]byte, (len(nodes)+1)/2)
	for i := range next {
		left := nodes[2*i]
		right := left
		if 2*i+1 < len(nodes) {
			right = nodes[2*i+1]
		}
		next[i] = hashParent(left, right)
	}
	return next
}

// MerkleRoot returns the canonical root or "" for invalid input.
func MerkleRoot(data []byte) string {
	nodes, err := leaves(data)
	if err != nil {
		return ""
	}
	count := uint32(len(nodes))
	for len(nodes) > 1 {
		nodes = nextLevel(nodes)
	}
	root := wrapRoot(nodes[0], uint32(len(data)), count)
	return hex.EncodeToString(root[:])
}

func Build(data []byte, index uint32) (Proof, error) {
	batch, err := BuildBatch(data, []uint32{index})
	if err != nil {
		return Proof{}, err
	}
	return batch[0], nil
}

// BuildBatch constructs one tree and returns a complete opening for each
// challenge, preserving order and independently drawn duplicate indices.
func BuildBatch(data []byte, indices []uint32) ([]Proof, error) {
	if len(indices) == 0 || len(indices) > MaxBatch {
		return nil, errors.New("proof challenge count out of range")
	}
	nodes, err := leaves(data)
	if err != nil {
		return nil, err
	}
	out := make([]Proof, len(indices))
	for j, index := range indices {
		if index >= uint32(len(nodes)) {
			return nil, errors.New("proof leaf index out of range")
		}
		start := int(index) * LeafSize
		end := min(start+LeafSize, len(data))
		out[j] = Proof{Index: index, TotalBytes: uint32(len(data)), TotalLeaves: uint32(len(nodes)),
			Leaf: append([]byte(nil), data[start:end]...), Siblings: make([]string, 0, bits.Len(uint(len(nodes)-1)))}
	}
	for level := 0; len(nodes) > 1; level++ {
		for j, index := range indices {
			i := int(index) >> level
			sibling := i ^ 1
			if sibling >= len(nodes) {
				sibling = i
			}
			out[j].Siblings = append(out[j].Siblings, hex.EncodeToString(nodes[sibling][:]))
		}
		nodes = nextLevel(nodes)
	}
	return out, nil
}

func decodeHash(s string) ([32]byte, bool) {
	var hash [32]byte
	if len(s) != 64 {
		return hash, false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return hash, false
		}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return hash, false
	}
	copy(hash[:], b)
	return hash, true
}

// Verify strictly validates proof shape and exact byte/leaf counts before any
// hashing. Index and total length are committed to every leaf. Odd-width levels
// duplicate the last node and require the corresponding self-sibling proof.
func Verify(root string, p Proof) bool {
	expected, ok := decodeHash(root)
	if !ok {
		return false
	}
	if p.TotalBytes == 0 || p.TotalBytes > MaxShardBytes || p.TotalLeaves != (p.TotalBytes+LeafSize-1)/LeafSize || p.Index >= p.TotalLeaves {
		return false
	}
	leafLength := uint32(LeafSize)
	if p.Index == p.TotalLeaves-1 {
		leafLength = p.TotalBytes - p.Index*LeafSize
	}
	if len(p.Leaf) != int(leafLength) || len(p.Siblings) != bits.Len32(p.TotalLeaves-1) {
		return false
	}
	current := hashLeaf(p.Index, p.TotalBytes, p.Leaf)
	index, count := p.Index, p.TotalLeaves
	for _, s := range p.Siblings {
		sibling, ok := decodeHash(s)
		if !ok {
			return false
		}
		if index^1 >= count && !bytes.Equal(sibling[:], current[:]) {
			return false
		}
		if index%2 == 0 {
			current = hashParent(current, sibling)
		} else {
			current = hashParent(sibling, current)
		}
		index /= 2
		count = (count + 1) / 2
	}
	got := wrapRoot(current, p.TotalBytes, p.TotalLeaves)
	return got == expected
}
