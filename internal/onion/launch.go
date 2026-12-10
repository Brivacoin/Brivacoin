package onion

import (
	"context"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

const launchPort = "127.0.0.1:auto NoOnionTraffic IsolateDestAddr IsolateDestPort"

var errLaunchTarget = errors.New("destination unavailable on the launch proof transport")

// StartLaunchClient isolates the launch witnesses from all Vault circuits,
// onion identities, file transfers, and peer-controlled traffic. The returned
// client must be closed after each proof request, even on error.
func StartLaunchClient(ctx context.Context, dir string) (*http.Client, func(), error) {
	if dir == "" {
		return nil, nil, errors.New("missing launch state directory")
	}
	run, cancel := context.WithCancel(ctx)
	proc, socks, err := startTorProcess(run, filepath.Join(dir, "tor-launch"), "", true)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	tunnel, err := onionDialer(socks)
	if err != nil {
		cancel()
		proc.Close()
		return nil, nil, err
	}
	client := launchClient(run, tunnel)
	closeClient := sync.OnceFunc(func() {
		cancel()
		client.CloseIdleConnections()
		proc.Close()
	})
	go func() {
		select {
		case <-run.Done():
		case <-proc.done:
		}
		closeClient()
	}()
	return client, closeClient, nil
}

type launchTransport struct {
	ctx       context.Context
	transport *http.Transport
}

func (t *launchTransport) CloseIdleConnections() { t.transport.CloseIdleConnections() }

func (t *launchTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := t.ctx.Err(); err != nil {
		return nil, err
	}
	u := req.URL
	if u.User != nil || u.Opaque != "" || (req.Host != "" && req.Host != u.Host) {
		return nil, errLaunchTarget
	}
	switch u.Scheme {
	case "https":
		if req.Method != http.MethodGet || !isBeaconEndpoint(u.Host) {
			return nil, errLaunchTarget
		}
	case "http":
		if req.Method != http.MethodPost || (u.Host != "timestamp.digicert.com" && u.Host != "timestamp.digicert.com:80") {
			return nil, errLaunchTarget
		}
	default:
		return nil, errLaunchTarget
	}
	return t.transport.RoundTrip(req)
}

func isBeaconEndpoint(host string) bool {
	switch host {
	case "api.drand.sh", "api2.drand.sh", "api3.drand.sh", "api.drand.sh:443", "api2.drand.sh:443", "api3.drand.sh:443":
		return true
	}
	return false
}

func launchClient(ctx context.Context, tunnel proxy.ContextDialer) *http.Client {
	tr := &http.Transport{
		// No ProxyFromEnvironment or direct fallback. Pass host names verbatim
		// to Tor SOCKS5, so DNS lookup happens at the exit.
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if network != "tcp" {
				return nil, errLaunchTarget
			}
			switch addr {
			case "api.drand.sh:443", "api2.drand.sh:443", "api3.drand.sh:443", "timestamp.digicert.com:80":
			default:
				return nil, errLaunchTarget
			}
			dial, cancel := context.WithCancel(dialCtx)
			defer cancel()
			stop := context.AfterFunc(ctx, cancel)
			defer stop()
			return tunnel.DialContext(dial, "tcp", addr)
		},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		TLSHandshakeTimeout:    15 * time.Second,
		ResponseHeaderTimeout:  30 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		MaxConnsPerHost:        1,
	}
	return &http.Client{
		Transport:     &launchTransport{ctx: ctx, transport: tr},
		Timeout:       50 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}
