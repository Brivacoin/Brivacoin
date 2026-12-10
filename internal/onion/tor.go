// Package onion connects Vault participants through Tor and keeps local
// listeners on IPv4 loopback.
package onion

import (
	"brivacoin.local/ibr/internal/childprocess"
	"bufio"
	"bytes"
	"context"
	"crypto/sha3"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"brivacoin.local/ibr/internal/localfs"
)

const BridgeAddress = "127.0.0.1:31082"
const ServicePort = "31080"
const RelayAddress = "127.0.0.1:31081"

// ValidHost verifies the Tor v3 version and checksum, in addition to requiring
// a canonical base32 service name. User-supplied IP/DNS endpoints never enter
// the SOCKS CONNECT request.
func ValidHost(host string) bool {
	if len(host) != 62 || !strings.HasSuffix(host, ".onion") || strings.ToLower(host) != host {
		return false
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(host[:56]))
	if err != nil || len(raw) != 35 || raw[34] != 3 {
		return false
	}
	h := sha3.New256()
	h.Write([]byte(".onion checksum"))
	h.Write(raw[:32])
	h.Write(raw[34:])
	return bytes.Equal(h.Sum(nil)[:2], raw[32:34])
}

type process struct {
	cancel context.CancelFunc
	done   chan struct{}
	temp   string
	socks  string
	once   sync.Once
}

func (p *process) Close() {
	p.once.Do(func() {
		p.cancel()
		<-p.done
		_ = os.RemoveAll(p.temp) // unique control files; persistent onion keys and guards are elsewhere
	})
}

func torBinary() (string, error) {
	name := "tor"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(exe)
	dirs := []string{dir}
	if filepath.Base(dir) == "MacOS" && filepath.Base(filepath.Dir(dir)) == "Contents" {
		dirs = append(dirs, filepath.Join(filepath.Dir(dir), "Resources"), filepath.Dir(filepath.Dir(filepath.Dir(dir))))
	}
	for _, parent := range dirs {
		for _, subdir := range []string{filepath.Join("tor-bundle", "tor"), "tor"} {
			path := filepath.Join(parent, subdir, name)
			if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
				return path, nil
			}
		}
	}
	if path, err := exec.LookPath(name); err == nil {
		return path, nil
	}
	return "", errors.New("install the Tor Expert Bundle for this operating system and place its tor folder beside Brivacoin, or install the tor executable on PATH")
}

// Checks even Tor's own local control and proxy endpoints before dialing.
// Numeric loopback literals avoid DNS resolution at the OS boundary.
func loopbackEndpoint(address string) bool {
	ap, err := netip.ParseAddrPort(address)
	return err == nil && ap.Port() != 0 && ap.Addr() == netip.MustParseAddr("127.0.0.1")
}

func startTorProcess(ctx context.Context, dir, target string, launchOnly bool) (*process, string, error) {
	if launchOnly && target != "" {
		return nil, "", errors.New("launch transport cannot host a participant service")
	}
	if target != "" && !loopbackEndpoint(target) {
		return nil, "", errors.New("invalid local Tor service configuration")
	}
	bin, err := torBinary()
	if err != nil {
		return nil, "", err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return nil, "", err
	}
	if err = localfs.PrivateDir(dir); err != nil {
		return nil, "", err
	}
	temp, err := os.MkdirTemp(dir, "session-")
	if err != nil {
		return nil, "", err
	}
	owned := false
	defer func() {
		if !owned {
			_ = os.RemoveAll(temp)
		}
	}()
	config := filepath.Join(temp, "torrc")
	if err = os.WriteFile(config, nil, 0600); err != nil {
		return nil, "", err
	}
	args := []string{"--defaults-torrc", config, "-f", config, "--DataDirectory", dir,
		"--ControlPort", "127.0.0.1:auto", "--ControlPortWriteToFile", filepath.Join(temp, "control"),
		"--CookieAuthentication", "1", "--CookieAuthFile", filepath.Join(temp, "cookie"),
		"--ClientOnly", "1", "--Log", "warn stderr", "--__OwningControllerProcess", fmt.Sprint(os.Getpid())}
	// The signed expert bundle stores the IP-to-country databases next to tor/.
	for _, geo := range []struct{ flag, name string }{{"--GeoIPFile", "geoip"}, {"--GeoIPv6File", "geoip6"}} {
		path := filepath.Join(filepath.Dir(filepath.Dir(bin)), "data", geo.name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			args = append(args, geo.flag, path)
		}
	}
	if target != "" {
		if err = localfs.PrivateDir(filepath.Join(dir, "service")); err != nil {
			return nil, "", err
		}
		args = append(args, "--HiddenServiceDir", filepath.Join(dir, "service"),
			"--HiddenServiceVersion", "3", "--HiddenServicePort", ServicePort+" "+target)
	}
	if launchOnly {
		args = append(args, "--SocksPort", launchPort, "--SafeSocks", "1")
	} else {
		args = append(args, "--SocksPort", "127.0.0.1:auto OnionTrafficOnly")
	}
	run, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(run, bin, args...)
	childprocess.HideConsole(cmd)
	// The Linux expert bundle ships its shared libraries beside the executable.
	// Limit this library search path to the bundled child process.
	torDir := filepath.Dir(bin)
	if runtime.GOOS == "linux" && filepath.IsAbs(torDir) && filepath.Base(torDir) == "tor" && filepath.Base(filepath.Dir(torDir)) == "tor-bundle" {
		cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH="+torDir)
	}
	if err = cmd.Start(); err != nil {
		cancel()
		return nil, "", err
	}
	p := &process{cancel: cancel, done: make(chan struct{}), temp: temp}
	go func() { _ = cmd.Wait(); close(p.done) }()
	deadline, stop := context.WithTimeout(run, 30*time.Second)
	defer stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-deadline.Done():
			p.Close()
			return nil, "", fmt.Errorf("Tor failed to initialize its local listener: %w", deadline.Err())
		case <-p.done:
			p.Close()
			return nil, "", errors.New("Tor exited during startup; check the expert bundle and that this network is not running twice")
		case <-tick.C:
			ctrl, readErr := localfs.Read(filepath.Join(temp, "control"), 128)
			cookie, keyErr := localfs.Read(filepath.Join(temp, "cookie"), 32)
			address := strings.TrimPrefix(strings.TrimSpace(string(ctrl)), "PORT=")
			if readErr != nil || keyErr != nil || len(cookie) != 32 || !loopbackEndpoint(address) {
				continue
			}
			socks, authErr := listeners(deadline, address, cookie)
			clear(cookie)
			if authErr != nil || !loopbackEndpoint(socks) {
				continue
			}
			p.socks = socks
			if target != "" {
				raw, err := localfs.Read(filepath.Join(dir, "service", "hostname"), 128)
				hostname := strings.TrimSpace(string(raw))
				if err == nil && ValidHost(hostname) {
					owned = true
					return p, hostname, nil
				}
			} else {
				owned = true
				return p, socks, nil
			}
		}
	}
}

func listeners(ctx context.Context, address string, cookie []byte) (string, error) {
	if !loopbackEndpoint(address) || len(cookie) != 32 {
		return "", errors.New("invalid Tor control endpoint")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", address)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	r := bufio.NewReaderSize(conn, 1024)
	if _, err = fmt.Fprintf(conn, "AUTHENTICATE %s\r\n", hex.EncodeToString(cookie)); err != nil {
		return "", err
	}
	if line, e := r.ReadSlice('\n'); e != nil || string(line) != "250 OK\r\n" {
		return "", errors.New("Tor controller authentication failed")
	}
	if _, err = fmt.Fprint(conn, "GETINFO net/listeners/socks\r\n"); err != nil {
		return "", err
	}
	line, err := r.ReadSlice('\n')
	if err != nil {
		return "", err
	}
	const prefix = "250-net/listeners/socks="
	reply := strings.TrimSuffix(string(line), "\r\n")
	if !strings.HasPrefix(reply, prefix) {
		return "", errors.New("unexpected Tor control listener response")
	}
	value := strings.Trim(strings.TrimSpace(strings.TrimPrefix(reply, prefix)), "\"")
	end, err := r.ReadSlice('\n')
	if err != nil || string(end) != "250 OK\r\n" {
		return "", errors.New("incomplete Tor control response")
	}
	if value != "" && !loopbackEndpoint(value) {
		return "", errors.New("Tor SOCKS is not bound to the expected loopback address")
	}
	return value, nil
}
