package app

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/policy"
)

// Three real libp2p nodes: pay for storage with a single remote host, shut down
// the owner, and join a fresh storage host. The coordinator is the survivor.
// A read-back from the new vault must equal the committed ciphertext.
func TestRepairPaidShardAfterOwnerDisconnects(t *testing.T) {
	coordinator := runningServiceForChain(t, "ibr-lab-owner-offline-repair")
	owner := followerService(t, coordinator)
	discoverAppHosts(t, owner, []*Service{coordinator})
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := owner.rpc.RequestWelcome(ctx, coordinator.node.ID()); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "message.txt")
	if err := os.WriteFile(source, []byte("offline replica repair"),0600); err!=nil { t.Fatal(err) }
	q,err:=owner.QuotePath(source)
	if err!=nil {t.Fatal(err)}
	f,err:=owner.Upload(q.Token,0)
	if err!=nil {t.Fatal(err)}
	rec:=owner.files[f.ID]
	if !rec.Lease.AutoRepair || len(rec.Lease.Assignments)!=1 { t.Fatal("expected one signed repair-enabled replica") }
	a:=rec.Lease.Assignments[0]
	waitUntil:=time.Unix(coordinator.cfg.Network.Ledger.GenesisTime + int64(rec.Lease.StartSlot+1)*coordinator.cfg.Network.Ledger.SlotSeconds(),0)
	if wait:=time.Until(waitUntil);wait>0 {
		select {case <-time.After(wait+100*time.Millisecond): case <-ctx.Done(): t.Fatal(ctx.Err())}
	}
	if _,err=coordinator.engine.Tick(ctx,time.Now());err!=nil {t.Fatal(err)}
	if _,ok:=coordinator.ledger.ConfirmedTransaction(rec.PaymentID);!ok {t.Fatal("payment not settled")}
	if err=owner.Close();err!=nil {t.Fatal(err)}
	target:=followerService(t,coordinator)
	if err=target.node.Publish(ctx);err!=nil {t.Fatal(err)}
	if _,err=coordinator.node.Discover(ctx);err!=nil {t.Fatal(err)}
	original,err:=coordinator.vault.Get(a.Hash)
	if err!=nil {t.Fatal(err)}
	if _,err=coordinator.node.PutForLease(ctx,target.node.ID(),original,rec.Lease.ID);err==nil {t.Fatal("unplanned repair write accepted")}
	health:=map[string]policy.RepairObservation{}
	coordinator.delegatedRepairRound(ctx, health, time.Now())
	got,err:=target.vault.Get(a.Hash)
	if err!=nil || !bytes.Equal(original,got) {t.Fatalf("secondary vault lacks verified ciphertext: %v",err)}
	all,err:=coordinator.engine.RepairLocations(rec.Lease.Owner(),rec.Lease.ID)
	if err!=nil || len(all)!=2 {t.Fatalf("repair placements not committed: %v (%d)",err,len(all))}
	if _,err=target.rpc.RepairLocations(ctx,coordinator.node.ID(),rec.Lease.ID);err==nil {t.Fatal("another wallet obtained placement metadata")}
	if err=coordinator.engine.AuthorizeUpload(coordinator.wallet.Address(),target.node.ID(),rec.Lease.ID,a.Hash,a.Size);err==nil {t.Fatal("temporary repair grant remained active")}
}
