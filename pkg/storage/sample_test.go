package storage

import (
	"bytes"
	"os"
	"testing"
)

func TestLiveReservationChallenge(t *testing.T) {
	v, path := testVault(t, 2)
	n, h := v.SampleReservation([32]byte{1})
	if n == 0 || n != v.ReservedBytes() || len(h) != 32 {
		t.Fatal("live vault not verified")
	}
	_, h2 := v.SampleReservation([32]byte{2})
	if bytes.Equal(h, h2) {
		t.Fatal("nonce ignored")
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	if n, _ := v.SampleReservation([32]byte{}); n != 0 {
		t.Fatal("closed vault counted")
	}
	if err := os.Truncate(path, MinCapacity); err != nil {
		t.Fatal(err)
	}
	if changed, err := Open(path); err == nil {
		defer changed.Close()
		if n, _ := changed.SampleReservation([32]byte{}); n > uint64(MinCapacity) {
			t.Fatal("truncated vault counted")
		}
	}
}
