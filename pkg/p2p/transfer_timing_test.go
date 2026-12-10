package p2p

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
)

func TestShardTimingPreservesAdmissionAndReceipt(t *testing.T) {
	host, vault := localNode(t, true, nil)
	client, _ := localNode(t, false, host.Addresses()[:1])
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	lease := hashData([]byte("test-lease"))
	body := bytes.Repeat([]byte("z"), 2*progressChunk+1)
	sent := 0
	count := func(n int) { sent += n }
	_, attempt, err := client.PutForLeaseTimed(ctx, client.ID(), body, lease, count)
	if err == nil || attempt.FailureStage != 1 || attempt.Open <= 0 || attempt.Admission != 0 || attempt.Write != 0 || attempt.Receipt != 0 || sent != 0 {
		t.Fatalf("open failure misreported: %+v %v", attempt, err)
	}
	const pause = 25 * time.Millisecond
	host.SetUploadAuthorizer(func(context.Context, string, string, string, uint32) error {
		time.Sleep(pause)
		return errors.New("lease not yet authorized")
	})
	_, attempt, err = client.PutForLeaseTimed(ctx, host.ID(), body, lease, count)
	if err == nil || attempt.FailureStage != 2 || attempt.Open <= 0 || attempt.Admission < pause/2 || attempt.Write != 0 || attempt.Receipt != 0 || sent != 0 || vault.Stats().Used != 0 {
		t.Fatalf("rejected upload changed data or timing: %+v %v", attempt, err)
	}
	host.SetUploadAuthorizer(func(context.Context, string, string, string, uint32) error { return nil })
	r, attempt, err := client.PutForLeaseTimed(ctx, host.ID(), body, lease, count)
	if err != nil || r.PeerID != host.ID() || attempt.FailureStage != 0 || attempt.Open <= 0 || attempt.Admission <= 0 || attempt.Write <= 0 || attempt.Receipt <= 0 || sent != len(body) || vault.Stats().Used != int64(len(body)) {
		t.Fatalf("successful upload changed data or timing: %+v %v", attempt, err)
	}
	// A receiver that returns an incorrect receipt must never be counted as
	// successful, even when all the payload writes succeeded.
	host.h.SetStreamHandler(host.protocol, func(s network.Stream) {
		defer s.Close()
		_ = s.SetDeadline(time.Now().Add(5 * time.Second))
		var req request
		if readFrame(s, &req) != nil || writeFrame(s, response{OK: true}) != nil {
			return
		}
		if _, err := io.CopyN(io.Discard, s, int64(req.Size)); err != nil {
			return
		}
		time.Sleep(pause)
		_ = writeFrame(s, response{OK: true, Size: req.Size, Hash: hashData([]byte("other"))})
	})
	sent = 0
	_, attempt, err = client.PutForLeaseTimed(ctx, host.ID(), body, lease, count)
	if err == nil || attempt.FailureStage != 4 || attempt.Write <= 0 || attempt.Receipt <= 0 || attempt.Write+attempt.Receipt < pause/2 || sent != len(body) {
		t.Fatalf("incorrect receipt handling: %+v %v", attempt, err)
	}
}
