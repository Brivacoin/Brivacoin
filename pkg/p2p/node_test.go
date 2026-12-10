package p2p

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/filecrypto"
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/storage"
)

func localNode(t *testing.T, vault bool, bootstrap []string) (*Node, *storage.Vault) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var v *storage.Vault
	var err error
	if vault {
		v, err = storage.Create(filepath.Join(t.TempDir(), "vault.dat"), 32<<20)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = v.Close() })
	}
	n, err := New(ctx, Config{Vault: v, AllowPrivate: true, Network: "integration-v2", Bootstrap: bootstrap,
		Listen: []string{fmt.Sprintf("/ip4/%s/tcp/0", net.IPv4(127, 0, 0, 1).String())}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n, v
}

func awaitDiscovery(t *testing.T, client *Node, hosts []*Node) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		for _, host := range hosts {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = host.Publish(ctx)
			cancel()
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		found, err := client.Discover(ctx)
		cancel()
		if err == nil && len(found) == len(hosts) {
			ready := true
			for _, info := range found {
				pctx, stop := context.WithTimeout(context.Background(), time.Second)
				if client.Probe(pctx, info.ID.String()) != nil {
					ready = false
				}
				stop()
			}
			if ready {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("Signed peer-exchange discovery did not find all three storage hosts")
}

// TestFourNodeRoundTrip runs real encrypted libp2p TCP streams on four distinct
// ephemeral ports. The client is configured with ONE bootstrap, not all hosts;
// the two additional storage hosts are found through signed peer-exchange advertisements.
func TestFourNodeRoundTrip(t *testing.T) {
	seed, v0 := localNode(t, true, nil)
	h1, v1 := localNode(t, true, seed.Addresses()[:1])
	h2, v2 := localNode(t, true, seed.Addresses()[:1])
	client, _ := localNode(t, false, seed.Addresses()[:1])
	hosts := []*Node{seed, h1, h2}
	vaults := []*storage.Vault{v0, v1, v2}
	for _, h := range hosts {
		if err := h.SetWriteAllowlist([]string{client.ID()}); err != nil {
			t.Fatal(err)
		}
	}
	awaitDiscovery(t, client, hosts)
	data := make([]byte, 2*storage.ShardSize+357)
	seedBytes := make([]byte, 64)
	if _, err := rand.Read(data); err != nil {
		t.Fatal(err)
	}
	if _, err := rand.Read(seedBytes); err != nil {
		t.Fatal(err)
	}
	placements := make(map[string][]Replica)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	m, err := filecrypto.Encrypt(seedBytes, "integration.bin", bytes.NewReader(data), func(hash string, ciphertext []byte) error {
		replicas, e := client.Replicate(ctx, ciphertext, 3)
		if e != nil {
			return e
		}
		if len(replicas) != 3 {
			return fmt.Errorf("expected 3 acknowledgements")
		}
		seen := map[string]bool{}
		for _, r := range replicas {
			if seen[r.PeerID] || r.PeerID == client.ID() {
				return fmt.Errorf("non-distinct replica")
			}
			seen[r.PeerID] = true
		}
		placements[hash] = replicas
		for _, v := range vaults {
			if !v.Has(hash) {
				return fmt.Errorf("acknowledged host is missing ciphertext")
			}
		}
		p, e := client.RequestProof(ctx, replicas[0].PeerID, hash, 0)
		if e != nil {
			return e
		}
		if !proof.Verify(proof.MerkleRoot(ciphertext), p) {
			return fmt.Errorf("invalid returned proof")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Shards) < 3 {
		t.Fatalf("expected multiple shards, got %d", len(m.Shards))
	}
	encryptedManifest, err := filecrypto.SealManifest(seedBytes, m)
	if err != nil {
		t.Fatal(err)
	}
	m, err = filecrypto.OpenManifest(seedBytes, encryptedManifest)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = filecrypto.Decrypt(seedBytes, m, func(hash string) ([]byte, error) { return client.Fetch(ctx, hash, placements[hash]) }, &out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, out.Bytes()) {
		t.Fatal("downloaded plaintext differs from the original")
	}
	if received, sent := client.Traffic(); received < int64(len(data)) || sent < int64(len(data)) {
		t.Fatalf("peer traffic excluded transfers: received %d, sent %d, file %d bytes", received, sent, len(data))
	}
	// A fourth replica requires a fourth REMOTE host; the client cannot silently
	// count itself as redundancy and no partial success is reported as complete.
	if _, err = client.Replicate(ctx, []byte("ciphertext example"), 4); err == nil {
		t.Fatal("accepted four copies with only three storage peers")
	}
	if err = h1.Close(); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	err = filecrypto.Decrypt(seedBytes, m, func(hash string) ([]byte, error) { return client.Fetch(ctx, hash, placements[hash]) }, &out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, out.Bytes()) {
		t.Fatal("surviving replicas could not restore original")
	}
}

func TestUnauthorizedAndMalformedUploads(t *testing.T) {
	h, v := localNode(t, true, nil)
	client, _ := localNode(t, false, h.Addresses()[:1])
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := client.Put(ctx, h.ID(), []byte("encrypted data")); err == nil {
		t.Fatal("default upload policy must deny")
	}
	if v.Stats().Shards != 0 {
		t.Fatal("unauthorized data was written")
	}
	if err := h.SetWriteAllowlist([]string{client.ID()}); err != nil {
		t.Fatal(err)
	}
	s, close, err := client.open(ctx, h.ID())
	if err != nil {
		t.Fatal(err)
	}
	if err = writeFrame(s, request{Version: wireVersion, Op: "put", Hash: hashData([]byte("wrong")), Size: 5}); err != nil {
		t.Fatal(err)
	}
	var ready response
	if err = readFrame(s, &ready); err != nil || !ready.OK {
		t.Fatalf("handshake: %v", err)
	}
	if err = writeAll(s, []byte("other")); err != nil {
		t.Fatal(err)
	}
	var reply response
	if err = readFrame(s, &reply); err != nil {
		t.Fatal(err)
	}
	close()
	if reply.OK || v.Stats().Shards != 0 {
		t.Fatal("hash-mismatched payload was accepted")
	}
	s, close, err = client.open(ctx, h.ID())
	if err != nil {
		t.Fatal(err)
	}
	if err = writeFrame(s, request{Version: wireVersion, Op: "get", Hash: "../../outside"}); err != nil {
		t.Fatal(err)
	}
	if err = readFrame(s, &reply); err != nil {
		t.Fatal(err)
	}
	close()
	if reply.OK || reply.Error != "invalid_hash" {
		t.Fatal("non-hash shard key was accepted")
	}
	s, close, err = client.open(ctx, h.ID())
	if err != nil {
		t.Fatal(err)
	}
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], ^uint32(0))
	if err = writeAll(s, length[:]); err != nil {
		t.Fatal(err)
	}
	if err = readFrame(s, &reply); err == nil {
		t.Fatal("unbounded frame prefix accepted")
	}
	close()
}

func TestFrameBoundsAndTrailingData(t *testing.T) {
	var buf bytes.Buffer
	if err := writeFrame(&buf, request{Version: wireVersion, Op: "probe"}); err != nil {
		t.Fatal(err)
	}
	var req request
	if err := readFrame(&buf, &req); err != nil {
		t.Fatal(err)
	}
	if req.Op != "probe" {
		t.Fatal("frame round trip failed")
	}
	for _, payload := range [][]byte{[]byte(`{"version":1,"op":"probe"} {}`), []byte(`{"version":1,"op":"probe","unknown":true}`)} {
		buf.Reset()
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(payload)))
		buf.Write(length[:])
		buf.Write(payload)
		if err := readFrame(&buf, &req); err == nil {
			t.Fatal("non-canonical frame accepted")
		}
	}
}

func TestInvalidIdentityAndNetwork(t *testing.T) {
	if _, err := New(context.Background(), Config{Identity: []byte("short")}); err == nil {
		t.Fatal("short identity accepted")
	}
	if _, err := New(context.Background(), Config{Network: "../../other"}); err == nil {
		t.Fatal("invalid network accepted")
	}
	if _, err := New(context.Background(), Config{WriteAllowlist: []string{"*"}}); err == nil {
		t.Fatal("wildcard upload permission accepted")
	}
}

func TestNetworkNameLengthMatchesLedger(t *testing.T) {
	if !networkName.Match(bytes.Repeat([]byte("n"), 64)) {
		t.Fatal("64-byte ledger chain ID cannot be used as a network scope")
	}
	if networkName.Match(bytes.Repeat([]byte("n"), 65)) {
		t.Fatal("network scope exceeds the ledger's maximum length")
	}
}
