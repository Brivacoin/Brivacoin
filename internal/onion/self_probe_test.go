package onion

import (
	"context"
	"testing"
)

func TestOnlineStartupProbeUsesOnlyOwnOnion(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	host := exampleServiceByte(12)
	p := &Participant{ctx: ctx, Hostname: host, tunnel: testRelayDialer{backup: host}}
	if !p.ProbeOwnService(ctx) {
		t.Fatal("routable self onion rejected")
	}
	p.Hostname = exampleServiceByte(13)
	if p.ProbeOwnService(ctx) {
		t.Fatal("non-routable onion reported online")
	}
	p.Hostname = host
	cancel()
	if p.ProbeOwnService(context.Background()) {
		t.Fatal("stopped participant reported online")
	}
}
