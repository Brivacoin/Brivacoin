package chainnet

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

func TestReservedLanesOnOccupiedDocumentRPCs(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	keys := []*wallet.Wallet{freshWallet(t), freshWallet(t), freshWallet(t)}
	cfg := ledger.Config{ChainID: "ibr-test-reserved-streams", GenesisTime: time.Now().UTC().Truncate(time.Hour).Add(-time.Hour).Unix()}
	for _, w := range keys {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	sort.Strings(cfg.CommitteeAddresses)
	open := func(w *wallet.Wallet) *Service {
		n := rpcNode(t, w, nil)
		l, err := ledger.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(n, w, l, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		v, err := ledger.OpenVoter(t.TempDir(), l, w)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.EnableCommittee(v, w); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s, client := open(keys[0]), open(keys[1])
	if err := client.Node.Connect(ctx, s.Node.Addresses()[0]); err != nil {
		t.Fatal(err)
	}
	fill := func(ch chan struct{}) {
		for range cap(ch) {
			ch <- struct{}{}
		}
		t.Cleanup(func() {
			for range cap(ch) {
				<-ch
			}
		})
	}
	fill(s.semaphore)
	id := s.Node.ID()
	if _, err := client.call(ctx, id, request{Method: "capacity"}); err == nil {
		t.Fatal("bulk lane was not saturated")
	}
	if r, err := client.call(WithWalletPriority(ctx), id, request{Method: "committee-member"}); err != nil || r.Identity == nil {
		t.Fatalf("wallet roster blocked by documents: %v", err)
	}
	if r, err := client.call(ctx, id, request{Method: "contact"}); err != nil || r.Contact == nil {
		t.Fatalf("contact blocked by documents: %v", err)
	}
	fill(s.lanes[paymentRPC].active)
	identity := client.bindIdentity(keys[1])
	if r, err := client.call(ctx, id, request{Method: "committee-member", Organizer: &identity}); err != nil || r.Identity == nil {
		t.Fatalf("round blocked by wallet or document saturation: %v", err)
	}
}

func TestStorageRequestsCannotUseReservedStreams(t *testing.T) {
	for _, method := range []string{"register", "reserve-upload", "upload-ready", "authorize-upload", "authorize-upload-batch", "capacity", "committee-storage-lease", "committee-storage-heads", "revise"} {
		req := request{Method: method}
		if requestLane(req) != bulkRPC || allowedLane(rewardRPC, req) || allowedLane(paymentRPC, req) {
			t.Fatalf("reserved lane granted to %s", method)
		}
	}
}

func TestRewardBeforeQueuedPaymentAndCancelledWaiter(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Second)
	defer stop()
	var g coordinatorGate
	if !g.TryLock() {
		t.Fatal("initial lock")
	}
	entered := make(chan string, 2)
	start := func(name string, reward bool) {
		go func() {
			if err := g.acquire(ctx, reward); err != nil {
				return
			}
			entered <- name
			g.Unlock()
		}()
	}
	start("wallet", false)
	start("reward", true)
	for {
		g.mu.Lock()
		n := g.waitingRewards
		g.mu.Unlock()
		if n == 1 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("reward was not queued")
		case <-time.After(time.Millisecond):
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := g.acquire(cancelled, true); !errors.Is(err, context.Canceled) {
		t.Fatal("cancel did not release waiting reward")
	}
	g.Unlock()
	for _, want := range []string{"reward", "wallet"} {
		select {
		case got := <-entered:
			if got != want {
				t.Fatalf("got %s before %s", got, want)
			}
		case <-ctx.Done():
			t.Fatalf("lost %s waiter", want)
		}
	}
}

func TestRewardGraceFitsPreviewSlot(t *testing.T) {
	genesis := time.Unix(1_700_000_000, 0)
	cfg := ledger.Config{ChainID: policy.PublicBetaPrefix + "grace", GenesisTime: genesis.Unix()}
	if rewardGrace(cfg, genesis.Add(11*time.Second)) != 2*time.Second {
		t.Fatal("hotspot grace lost early in slot")
	}
	if rewardGrace(cfg, genesis.Add(19*time.Second)) > 250*time.Millisecond {
		t.Fatal("slow seat consumes voting time")
	}
}
