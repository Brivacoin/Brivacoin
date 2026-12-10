package onion

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInstallParticipantIdentityIsBoundToKit(t *testing.T) {
	var seed, other [32]byte
	rand.Read(seed[:])
	rand.Read(other[:])
	dir := t.TempDir()
	if err := InstallParticipantIdentity(dir, seed); err != nil {
		t.Fatal(err)
	}
	if err := InstallParticipantIdentity(dir, seed); err != nil {
		t.Fatal(err)
	}
	if err := InstallParticipantIdentity(dir, other); err == nil {
		t.Fatal("different service overwrote kit identity")
	}
	if !ValidHost(ParticipantHostname(seed)) {
		t.Fatal("invalid public address")
	}
}

// Verify with the actual Tor executable that its expanded key format generates
// the identical public address without using our stored public key or hostname.
func TestTorRegeneratesPinnedOnionWithNetworkingDisabled(t *testing.T) {
	bin, err := exec.LookPath("tor")
	if err != nil {
		t.Skip("Tor binary not installed")
	}
	var seed [32]byte
	rand.Read(seed[:])
	root := t.TempDir()
	if err = InstallParticipantIdentity(root, seed); err != nil {
		t.Fatal(err)
	}
	svc := filepath.Join(root, "tor-participant", "service")
	hostname := filepath.Join(svc, "hostname")
	for _, name := range []string{"hostname", "hs_ed25519_public_key"} {
		if err = os.Remove(filepath.Join(svc, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.WriteFile(filepath.Join(root, "empty"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	cmd := exec.CommandContext(ctx, bin, "-f", filepath.Join(root, "empty"), "--DataDirectory", filepath.Join(root, "data"), "--DisableNetwork", "1", "--SocksPort", "0", "--HiddenServiceDir", svc, "--HiddenServicePort", "80 127.0.0.1:8080")
	var logs bytes.Buffer
	cmd.Stderr = &logs
	cmd.Stdout = &logs
	if err = cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	for ctx.Err() == nil {
		b, err := os.ReadFile(hostname)
		if err == nil && strings.TrimSpace(string(b)) == ParticipantHostname(seed) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	_ = cmd.Wait()
	t.Fatalf("Tor could not regenerate pinned address: %s", logs.Bytes())
}
