package launchstamp

import (
	"crypto/rand"
	"net/http"
	"os"
	"testing"
	"time"
)

// This opt-in test submits only a randomly generated digest. Production
// callers use Tor. Do not enable in an offline build or in ordinary CI.
func TestLiveDigiCert(t *testing.T) {
	if os.Getenv("IBR_LIVE_TIMESTAMP") != "1" {
		t.Skip("set IBR_LIVE_TIMESTAMP=1 to send a random test digest to the public timestamp service")
	}
	var imprint [32]byte
	rand.Read(imprint[:])
	start := time.Now().UTC()
	receipt, bundle, err := Request(t.Context(), &http.Client{Transport: http.DefaultTransport}, imprint)
	if err != nil {
		t.Fatal(err)
	}
	issued, err := Verify(imprint, receipt, bundle)
	if err != nil || issued.Before(start.Add(-time.Minute)) || issued.After(time.Now().Add(time.Minute)) {
		t.Fatal(issued, err)
	}
	t.Logf("DigiCert signed %v, compact record %d bytes, shared certificate chain %d bytes", issued, len(receipt), len(bundle))
}
