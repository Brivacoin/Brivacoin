package app

import (
	"testing"
	"time"
)

func TestSavedOnHostsExcludesResumedBytesFromRate(t *testing.T) {
	var b bulkManager
	f, closeFlow := b.startFlow("file", "upload", 12000, 3000)
	defer closeFlow()
	f.opened = time.Now().Add(-time.Second)
	f.add(8000)
	s := b.snapshots()["file"]
	if s.Bytes != 11000 || s.Acknowledged != 3000 || s.ReceiptRate != 0 {
		t.Fatal(s)
	}
	f.acknowledge(4000)
	s = b.snapshots()["file"]
	if s.Acknowledged != 7000 || s.ReceiptRate <= 0 || s.ReceiptRate > 4000 {
		t.Fatal(s)
	}
}
