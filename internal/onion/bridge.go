package onion

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"time"

	"golang.org/x/net/proxy"
)

// StartBridges creates one loopback entry per pinned onion relay. All bridges
// share a dedicated Tor process. An unreachable relay affects only its
// own SOCKS connection. The other relay paths remain independent.
func StartBridges(ctx context.Context, dir string, hosts []string) error {
	_, err := startBridges(ctx, dir, hosts, false)
	return err
}

// StartPrivateBridges leaves the ordinary participant's fixed bridge ports free.
// Each returned loopback endpoint belongs to the listener created by this call.
func StartPrivateBridges(ctx context.Context, dir string, hosts []string) ([]string, error) {
	return startBridges(ctx, dir, hosts, true)
}

func startBridges(ctx context.Context, dir string, hosts []string, ephemeral bool) ([]string, error) {
	if len(hosts) == 0 || len(hosts) > 8 {
		return nil, errors.New("the network profile requires one through eight onion services")
	}
	listeners := make([]net.Listener, 0, len(hosts))
	started := false
	defer func() {
		if !started {
			for _, l := range listeners {
				_ = l.Close()
			}
		}
	}()
	seen := make(map[string]bool)
	for i, hostname := range hosts {
		if !ValidHost(hostname) || seen[hostname] {
			return nil, errors.New("invalid or duplicate v3 onion service in the shared network profile")
		}
		seen[hostname] = true
		address := fmt.Sprintf("127.0.0.1:%d", 31082+i)
		if ephemeral {
			address = "127.0.0.1:0"
		}
		l, err := net.Listen("tcp4", address)
		if err != nil {
			return nil, fmt.Errorf("cannot bind local onion bridge %s; close the other Brivacoin instance before retrying", address)
		}
		listeners = append(listeners, l)
	}
	p, socks, err := startTorProcess(ctx, filepath.Join(dir, "tor-client"), "", false)
	if err != nil {
		return nil, err
	}
	tunnel, err := onionDialer(socks)
	if err != nil {
		p.Close()
		return nil, err
	}
	run, cancel := context.WithCancel(ctx)
	for i, l := range listeners {
		go serveBridge(run, l, tunnel, hosts[i])
	}
	started = true
	go func() {
		select {
		case <-run.Done():
		case <-p.done:
		}
		cancel()
		p.Close()
	}()
	endpoints := make([]string, len(listeners))
	for i, l := range listeners {
		endpoints[i] = l.Addr().String()
	}
	return endpoints, nil
}

func onionDialer(socks string) (proxy.ContextDialer, error) {
	if !loopbackEndpoint(socks) {
		return nil, errors.New("SOCKS must run on IPv4 loopback")
	}
	d, err := proxy.SOCKS5("tcp4", socks, nil, &net.Dialer{Timeout: 30 * time.Second})
	if err != nil {
		return nil, err
	}
	cd, ok := d.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("SOCKS dialer lacks cancellation")
	}
	return cd, nil
}

func serveBridge(ctx context.Context, listener net.Listener, d proxy.ContextDialer, hostname string) {
	defer listener.Close()
	if !ValidHost(hostname) || !loopbackEndpoint(listener.Addr().String()) {
		return
	}
	shutdown := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer shutdown()
	slots := make(chan struct{}, 24)
	for {
		local, err := listener.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				defer local.Close()
				dial, cancel := context.WithTimeout(ctx, 90*time.Second)
				remote, err := d.DialContext(dial, "tcp", net.JoinHostPort(hostname, ServicePort))
				cancel()
				if err != nil {
					return
				}
				defer remote.Close()
				closeAll := context.AfterFunc(ctx, func() { _ = local.Close(); _ = remote.Close() })
				defer closeAll()
				done := make(chan struct{}, 1)
				go func() { _, _ = io.Copy(remote, local); done <- struct{}{} }()
				go func() { _, _ = io.Copy(local, remote); done <- struct{}{} }()
				<-done
				_ = remote.Close()
				_ = local.Close()
				<-done
			}()
		default:
			local.Close()
		}
	}
}
