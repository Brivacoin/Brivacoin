package chainnet

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
)

func TestFollowerCanServeConfirmedBlocksWhenValidatorStops(t *testing.T) {
	fixture := newRPCFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	block, err := fixture.server.Ledger.MakeBlock(0, nil, []ledger.HostWeight{{Address: fixture.user.Address(), Bytes: 1024}})
	if err != nil {
		t.Fatal(err)
	}
	if err := block.Sign(fixture.validator); err != nil {
		t.Fatal(err)
	}
	if err := fixture.server.Ledger.ApplyBlock(block, time.Now()); err != nil {
		t.Fatal(err)
	}
	authority := fixture.server.Node.ID()
	if _, err := fixture.client.Sync(ctx, authority); err != nil {
		t.Fatal(err)
	}

	thirdWallet := freshWallet(t)
	thirdNode := rpcNode(t, thirdWallet, fixture.client.Node.Addresses()[:1])
	thirdLedger, err := ledger.New(fixture.cfg)
	if err != nil {
		t.Fatal(err)
	}
	third, err := New(thirdNode, thirdWallet, thirdLedger, nil, filepath.Join(t.TempDir(), "mirror-ledger.json"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(third.Close)

	// Shut down the validator's RPC service. Its private block key is never
	// loaded into either follower. Catch-up must copy the already signed block.
	fixture.server.Close()
	n, err := third.SyncAvailable(ctx, authority)
	if err != nil || n != 1 || thirdLedger.Tip() != block.Hash() {
		t.Fatalf("catch-up via follower got %d blocks, tip %s, error %v", n, thirdLedger.Tip(), err)
	}
	n, err = third.SyncAvailable(ctx, authority)
	if err != nil || n != 0 || thirdLedger.Height() != 1 {
		t.Fatalf("repeated catch-up got %d blocks, height %d, error %v", n, thirdLedger.Height(), err)
	}
}

func TestSynchronizationRejectsDifferentHistoryAtSameHeight(t *testing.T) {
	f := newRPCFixture(t)
	now := time.Now()
	for index, service := range []*Service{f.server, f.client} {
		b, err := service.Ledger.MakeBlock(0, nil, []ledger.HostWeight{{Address: f.user.Address(), Bytes: uint64(index+1) * 1024}})
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Sign(f.validator); err != nil {
			t.Fatal(err)
		}
		if err := service.Ledger.ApplyBlock(b, now); err != nil {
			t.Fatal(err)
		}
	}
	original := f.client.Ledger.Tip()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if _, err := f.client.Sync(ctx, f.server.Node.ID()); err == nil {
		t.Fatal("two conflicting histories at equal height reported as synchronized")
	}
	if f.client.Ledger.Tip() != original {
		t.Fatal("sync replaced the local committed chain")
	}
}
