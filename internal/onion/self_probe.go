package onion

import (
	"context"
	"net"
)

// ProbeOwnService uses the same onion-only transport as the wallet, never a
// clear-web address. A listening local SOCKS socket alone cannot pass this
// check; Tor has to complete the connection to our onion's service port.
func (p *Participant) ProbeOwnService(ctx context.Context) bool {
	if p == nil || p.tunnel == nil || !ValidHost(p.Hostname) || p.ctx.Err() != nil || ctx.Err() != nil {
		return false
	}
	conn, err := p.tunnel.DialContext(ctx, "tcp", net.JoinHostPort(p.Hostname, ServicePort))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return ctx.Err() == nil && p.ctx.Err() == nil
}
