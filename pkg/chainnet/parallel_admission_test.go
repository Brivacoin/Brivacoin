package chainnet

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestAdmissionReadsOverlapWithoutCachingIdentity(t *testing.T) {
	f := newRPCFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	identity := honestIdentity(f)
	identityEntered := make(chan struct{}, 1)
	rosterEntered := make(chan struct{}, 1)
	overrideServer(t, f.server, func(req request) response {
		var wait chan struct{}
		switch req.Method {
		case "identity":
			identityEntered <- struct{}{}
			wait = rosterEntered
		case "committee-member":
			rosterEntered <- struct{}{}
			wait = identityEntered
		default:
			return response{Error: "unexpected request"}
		}
		select {
		case <-wait:
			return response{Identity: &identity}
		case <-ctx.Done():
			return response{Error: "setup reads did not overlap"}
		}
	})
	lease := strings.Repeat("a", 64)
	lookup, err := f.client.lookupUpload(ctx, f.server.Node.ID(), lease)
	if err != nil || lookup.owner != f.validator.Address() {
		t.Fatalf("overlapping reads: %v, owner %q", err, lookup.owner)
	}

	// A later shard of the same lease cannot inherit a previous successful
	// lookup. The replacement responder does not prove wallet ownership.
	overrideServer(t, f.server, func(req request) response { return response{Error: "identity unavailable"} })
	if _, err := f.client.lookupUpload(ctx, f.server.Node.ID(), lease); err == nil {
		t.Fatal("identity reused after its lookup completed")
	}
}
