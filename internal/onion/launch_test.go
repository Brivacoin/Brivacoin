package onion

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type launchDialFunc func(context.Context, string, string) (net.Conn, error)

func (f launchDialFunc) DialContext(c context.Context, n, a string) (net.Conn, error) {
	return f(c, n, a)
}

func TestLaunchNarrowDestinationsAndShutdown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dials := make(chan string, 16)
	sentinel := errors.New("Tor unavailable")
	c := launchClient(ctx, launchDialFunc(func(_ context.Context, n, a string) (net.Conn, error) {
		dials <- n + " " + a
		return nil, sentinel
	}))
	for _, v := range []struct{ method, url, host string }{
		{"GET", "http://api.drand.sh:443/", ""},
		{"GET", "https://api.drand.sh:80/", ""},
		{"GET", "https://api.drand.sh.example.org/", ""},
		{"GET", "https://api.drand.sh@127.0.0.1:9050/", ""},
		{"GET", "https://example.org@api.drand.sh/", ""},
		{"GET", "https://api.drand.sh/", "example.org"},
		{"GET", "https://api.drand.sh./", ""},
		{"POST", "http://timestamp.digicert.com:81/", ""},
		{"GET", "http://timestamp.digicert.com/", ""},
		{"GET", "http://" + exampleService() + "/", ""},
		{"POST", "https://api.drand.sh/", ""},
		{"GET", "https://127.0.0.1/", ""},
	} {
		req, err := http.NewRequest(v.method, v.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if v.host != "" {
			req.Host = v.host
		}
		if _, err = c.Do(req); !errors.Is(err, errLaunchTarget) {
			t.Fatalf("wrong failure for %s: %v", v.url, err)
		}
	}
	if len(dials) > 0 {
		t.Fatal("unexpected SOCKS requests")
	}
	for _, host := range []string{"api.drand.sh", "api2.drand.sh", "api3.drand.sh"} {
		_, err := c.Get("https://" + host + "/v2")
		if !errors.Is(err, sentinel) {
			t.Fatalf("should surface SOCKS failure and never go direct: %v", err)
		}
		if got := <-dials; got != "tcp "+host+":443" {
			t.Fatal(got)
		}
	}
	cancel()
	if _, err := c.Get("https://api.drand.sh/"); !errors.Is(err, context.Canceled) || len(dials) > 0 {
		t.Fatal("client reusable after shutdown")
	}
}

func TestLaunchTimestampNameThroughSOCKSWithoutRedirect(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	clientDialer, err := onionDialer(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c := launchClient(ctx, clientDialer)
	server := func() error {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
		greeting := make([]byte, 3)
		if _, err = io.ReadFull(conn, greeting); err != nil || !bytes.Equal(greeting, []byte{5, 1, 0}) {
			return errors.New("missing SOCKS greeting")
		}
		if _, err = conn.Write([]byte{5, 0}); err != nil {
			return err
		}
		req := make([]byte, 5)
		if _, err = io.ReadFull(conn, req); err != nil || !bytes.Equal(req[:4], []byte{5, 1, 0, 3}) {
			return errors.New("expected SOCKS hostname without DNS resolution")
		}
		domain := make([]byte, int(req[4])+2)
		if _, err = io.ReadFull(conn, domain); err != nil || string(domain[:len(domain)-2]) != "timestamp.digicert.com" || binary.BigEndian.Uint16(domain[len(domain)-2:]) != 80 {
			return errors.New("unexpected SOCKS endpoint")
		}
		if _, err = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
			return err
		}
		r, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return err
		}
		body, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || r.Method != "POST" || string(body) != "imprint" {
			return errors.New("wrong timestamp request")
		}
		_, err = fmt.Fprint(conn, "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://api.drand.sh/\r\nContent-Length: 0\r\n\r\n")
		return err
	}
	done := make(chan error, 1)
	go func() { done <- server() }()
	req, err := http.NewRequestWithContext(ctx, "POST", "http://timestamp.digicert.com", strings.NewReader("imprint"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 307 {
		t.Fatal("followed redirect")
	}
}

func TestLaunchNeverServesOnions(t *testing.T) {
	ctx := context.Background()
	if _, _, err := StartLaunchClient(ctx, ""); err == nil {
		t.Fatal("empty directory accepted")
	}
	if _, _, err := startTorProcess(ctx, t.TempDir(), RelayAddress, true); err == nil {
		t.Fatal("allowed launch service")
	}
	if _, _, err := startTorProcess(ctx, t.TempDir(), "192.0.2.1:8000", false); err == nil {
		t.Fatal("allowed a non-loopback service")
	}
}
