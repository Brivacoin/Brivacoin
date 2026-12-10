package onion

import (
	"context"
	"crypto/rand"
	"os"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/launchbeacon"
	"brivacoin.local/ibr/pkg/launchstamp"
)

// Explicit test with random data. No wallet, chain or file is opened.
func TestPublicLaunchServicesViaTor(t *testing.T) {
	if os.Getenv("IBR_TEST_LAUNCH_TOR") != "1" {
		t.Skip("opt in with the packaged Tor runtime and public network access")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Second)
	defer cancel()
	c, stop, err := StartLaunchClient(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	var hash [32]byte
	rand.Read(hash[:])
	var beaconOK, stampOK bool
	for ctx.Err() == nil {
		if !beaconOK {
			_, e := launchbeacon.Fetch(ctx, c, launchbeacon.Round(time.Now().Add(-30*time.Second)))
			beaconOK = e == nil
			t.Log("quicknet verified", beaconOK, e)
		}
		if !stampOK {
			receipt, bundle, e := launchstamp.Request(ctx, c, hash)
			if e == nil {
				_, e = launchstamp.Verify(hash, receipt, bundle)
			}
			stampOK = e == nil
			t.Log("DigiCert timestamp verified", stampOK, e)
		}
		if beaconOK && stampOK {
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
		}
	}
	t.Fatalf("external checks via Tor incomplete, quicknet=%t timestamp=%t", beaconOK, stampOK)
}
