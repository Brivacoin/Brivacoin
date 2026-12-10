package p2p

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestPurgeSerializesWithAdmittedUpload(t *testing.T) {
	host,v := localNode(t,true,nil)
	client,_ := localNode(t,false,host.Addresses()[:1])
	content := []byte("ciphertext already in transit")
	hash, lease := hashData(content), hashData([]byte("paid lease"))
	ctx,cancel := context.WithTimeout(context.Background(),15*time.Second)
	defer cancel()
	var retired atomic.Bool
	host.SetUploadAuthorizer(func(_ context.Context,_ string,id,h string,_ uint32) error {
		if retired.Load() || id != lease || h != hash {
			return errors.New("lease inactive")
		}
		return nil
	})
	stream,closeStream,err := client.open(ctx,host.ID())
	if err != nil {
		t.Fatal(err)
	}
	defer closeStream()
	req := request{Version:wireVersion, Op:"put", Hash:hash, Size:uint32(len(content)), LeaseID:lease}
	if err = writeFrame(stream,req); err != nil {
		t.Fatal(err)
	}
	var reply response
	if err = readFrame(stream,&reply); err != nil || !reply.OK {
		t.Fatalf("put admission: %v %+v",err,reply)
	}
	retired.Store(true)
	done := make(chan error,1)
	go func(){
		done <- host.PurgeAuthorized(ctx,lease,hash,func(context.Context) error { return nil })
	}()
	if err = writeAll(stream,content); err != nil {
		t.Fatal(err)
	}
	if err = readFrame(stream,&reply); err != nil || !reply.OK {
		t.Fatalf("put receipt: %v %+v",err,reply)
	}
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if v.Has(hash) {
		t.Fatal("late write restored retired replica")
	}
	if err = host.StoreRepair(ctx,host.ID(),lease,content); err == nil || v.Has(hash) {
		t.Fatal("retired repair recreated the replica")
	}
	if _,err = client.PutForLease(ctx,host.ID(),content,lease); err == nil || v.Has(hash) {
		t.Fatal("retired upload recreated the replica")
	}
	if err = host.PurgeAuthorized(ctx,lease,hash,func(context.Context) error { return errors.New("invalid signature") }); err == nil {
		t.Fatal("returned success on an unauthorized release for absent bytes")
	}
}

func TestPurgeChecksLegacyVaultWithoutUploadAuthorizer(t *testing.T) {
	host, vault := localNode(t, true, nil)
	hash, err := vault.Put([]byte("manually admitted ciphertext"))
	if err != nil {
		t.Fatal(err)
	}
	lease := hashData([]byte("lease presented for a legacy shard"))
	checked := false
	err = host.PurgeAuthorized(context.Background(), lease, hash, func(context.Context) error {
		checked = true
		return nil
	})
	if !checked || !errors.Is(err, ErrUnattributedReplica) || !vault.Has(hash) {
		t.Fatalf("legacy deletion did not preserve and classify the shard: %v", err)
	}
}
