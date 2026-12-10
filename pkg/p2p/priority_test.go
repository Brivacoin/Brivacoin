package p2p

import (
	"bytes"
	"context"
	"errors"
	"testing"
)

func TestActiveDataYieldsAndResumesWithoutChangingPayload(t *testing.T) {
	n := new(Node)
	var p Priority
	n.SetPriority(&p)
	var out bytes.Buffer
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	data := bytes.Repeat([]byte{42}, 3*progressChunk+7)
	var finish func()
	err := n.writeBulk(ctx, &out, data, func(written int) {
		if finish == nil {
			finish = p.BeginReward()
			cancel()
		}
	})
	if !errors.Is(err, context.Canceled) || out.Len() != progressChunk {
		t.Fatalf("did not yield after first chunk: %d, %v", out.Len(), err)
	}
	finish()
	if err = n.writeBulk(t.Context(), &out, data[out.Len():], nil); err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("wire payload changed: %v", err)
	}
}
