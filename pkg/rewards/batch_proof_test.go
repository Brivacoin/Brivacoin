package rewards

import (
	"context"
	"testing"

	"brivacoin.local/ibr/pkg/proof"
)

type testBatchVerifier struct {
	Verifier
	data  []byte
	mode  string
	calls int
}

func (v *testBatchVerifier) RequestProofs(_ context.Context, _, _ string, indices []uint32) ([]proof.Proof, error) {
	v.calls++
	if v.mode == "change challenge" {
		indices[0] ^= 1
	}
	ps, err := proof.BuildBatch(v.data, indices)
	if err != nil {
		return nil, err
	}
	switch v.mode {
	case "missing":
		ps = ps[:len(ps)-1]
	case "extra":
		ps = append(ps, ps[0])
	case "corrupt":
		ps[len(ps)-1].Leaf[0] ^= 1
	case "length":
		ps[0].TotalBytes--
	}
	return ps, nil
}

func TestBatchVerificationChecksEveryOpening(t *testing.T) {
	v := &testBatchVerifier{data: make([]byte, 2*proof.LeafSize)}
	e := &Engine{cfg: Config{Verifier: v}}
	a := Assignment{Root: proof.MerkleRoot(v.data), Size: uint32(len(v.data))}
	for _, mode := range []string{"valid", "missing", "extra", "corrupt", "length", "change challenge"} {
		v.calls = 0
		v.mode = mode
		valid, err := e.verifyAssignment(context.Background(), a)
		if err != nil || valid != (mode == "valid") || v.calls != 1 {
			t.Fatalf("%s: valid=%v, err=%v, requests=%d", mode, valid, err, v.calls)
		}
	}
}
