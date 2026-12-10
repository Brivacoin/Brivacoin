package chainnet

import (
	"errors"
	"strings"
	"testing"
)

func TestAdmissionBatchCommitsEveryShard(t *testing.T) {
	owner := freshWallet(t).Address()
	b := admissionBatch{owner, strings.Repeat("a", 64), []admissionItem{{strings.Repeat("b", 64), 73}, {strings.Repeat("c", 64), 109}}}
	grant := func(o, h, l, d string, n uint32) error {
		if o == owner && h == "target" && l == b.Lease && ((d == b.Items[0].Hash && n == 73) || (d == b.Items[1].Hash && n == 109)) {
			return nil
		}
		return errors.New("not assigned")
	}
	r := b.check("target", grant)
	if r.Accepted != b.receipt("target") || r.Accepted == b.Lease || r.Accepted == b.receipt("different") {
		t.Fatal("batch commitment")
	}
	if b.check("different", grant).Error == "" {
		t.Fatal("wrong holder admitted")
	}
	b.Items[1].Size++
	if b.check("target", grant).Error == "" || r.Accepted == b.receipt("target") {
		t.Fatal("one mismatching item invalidates batch")
	}
	b.Items[1] = b.Items[0]
	if b.check("target", grant).Error == "" {
		t.Fatal("duplicate shard")
	}
	b.Items = b.Items[:1]
	if b.check("target", grant).Error == "" {
		t.Fatal("must use individual authorization")
	}
}
