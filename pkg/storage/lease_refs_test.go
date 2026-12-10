package storage

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestReleaseLeasePreservesOtherUsersAndLegacy(t *testing.T) {
	one, two, foreign := strings.Repeat("1",64), strings.Repeat("2",64), strings.Repeat("3",64)
	v, path := testVault(t, 3)
	data := []byte("shared ciphertext")
	h, err := v.PutForLease(data, one)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.PutForLease(data, two); err != nil {
		t.Fatal(err)
	}
	if err := v.Close(); err != nil {
		t.Fatal(err)
	}
	v, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()

	for _, id := range []string{foreign, one, one} {
		if err := v.ReleaseLease(h,id); err != nil {
			t.Fatal(err)
		}
		if !v.Has(h) {
			t.Fatal("deleted another lease's shared ciphertext")
		}
	}
	if err := v.ReleaseLease(h,two); err != nil || v.Has(h) {
		t.Fatalf("last reference: %v",err)
	}
	if err := v.ReleaseLease(h,two); err != nil {
		t.Fatalf("retry: %v",err)
	}

	for _, legacyFirst := range []bool{true,false} {
		data := []byte("legacy before new")
		if !legacyFirst { data = []byte("legacy after new") }
		if legacyFirst {
			if _, err = v.Put(data); err != nil {
				t.Fatal(err)
			}
		}
		h, err = v.PutForLease(data,one)
		if err != nil {
			t.Fatal(err)
		}
		if !legacyFirst {
			if _, err = v.Put(data); err != nil {
				t.Fatal(err)
			}
		}
		if err := v.ReleaseLease(h,one); !errors.Is(err,ErrUnattributedReplica) || !v.Has(h) {
			t.Fatalf("unattributed ciphertext must survive, legacy first=%t: %v",legacyFirst,err)
		}
	}
}

func TestReleaseLeaseFailsClosedOnMissingReferenceSet(t *testing.T) {
	v,_ := testVault(t,1)
	a,b := strings.Repeat("a",64),strings.Repeat("b",64)
	data := []byte("ciphertext on two leases")
	h,err := v.PutForLease(data,a)
	if err != nil {
		t.Fatal(err)
	}
	if _,err = v.PutForLease(data,b); err != nil {
		t.Fatal(err)
	}
	e := v.index[h]
	if err = os.Remove(v.leaseSetFile(e.slot,e.record.copy)); err != nil {
		t.Fatal(err)
	}
	if err = v.ReleaseLease(h,a); !errors.Is(err,ErrCorrupt) || !v.Has(h) {
		t.Fatalf("missing ref set corrupted a replica: %v",err)
	}
}
