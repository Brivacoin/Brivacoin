package app

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/policy"
)

func TestStorageRetrySeesLateHostBeforePayment(t *testing.T) {
	owner := runningServiceForChain(t, "ibr-lab-late-host")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	type result struct {
		hosts []storageCandidate
		plan  [][]int
		err   error
	}
	done := make(chan result, 1)
	go func() {
		hosts, plan, err := owner.planUploadHosts(ctx, 1, 8*time.Second)
		done <- result{hosts, plan, err}
	}()
	for len(owner.State().Logs) == 0 {
		select {
		case <-ctx.Done():
			t.Fatal("no discovery progress")
		case <-time.After(10 * time.Millisecond):
		}
	}
	host := followerService(t, owner)
	got := <-done
	if got.err != nil || len(got.hosts) != 1 || len(got.plan) != 1 || len(got.plan[0]) != 1 || got.hosts[got.plan[0][0]].peerID != host.node.ID() {
		t.Fatalf("late host not selected: %+v", got)
	}
	if owner.ledger.Height() != 0 || host.vault.Stats().Used != 0 {
		t.Fatal("preflight changed the ledger or stored bytes")
	}
	cancel()
	if _, _, err := owner.planUploadHosts(ctx, 1, time.Minute); err != context.Canceled {
		t.Fatalf("cancelled search continued: %v", err)
	}
}

func TestUploadPoolDoesNotWaitForStragglerOrDiscovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	ids := []string{"slow", "empty", "self", "a", "b", "c", "d"}
	var stopped atomic.Int64
	wait := func(ctx context.Context) {
		<-ctx.Done()
		stopped.Add(1)
	}
	hosts, err := probeUploadPool(ctx, 9, "owner", ids,
		func(c context.Context) []string { wait(c); return nil },
		func(c context.Context, id string) storageCandidate {
			switch id {
			case "slow":
				wait(c)
				return storageCandidate{}
			case "empty":
				return storageCandidate{id, "e", 0}
			case "self":
				return storageCandidate{id, "owner", 30}
			}
			return storageCandidate{id, id, 10}
		})
	if err != nil || len(hosts) != 4 || stopped.Load() != 2 {
		t.Fatalf("unexpected result %v %v, canceled %d", hosts, err, stopped.Load())
	}
	for _, h := range hosts {
		if h.address == "owner" || h.slots == 0 {
			t.Fatalf("ineligible destination: %+v", h)
		}
	}
}

func TestUploadPoolCountsCapacityOnceAndUsesLateResponse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ids := []string{"a", "again", "timeout"}
	got, err := probeUploadPool(ctx, 9, "owner", ids,
		func(c context.Context) []string {
			time.Sleep(100 * time.Millisecond)
			return []string{"a", "b", "c"}
		},
		func(c context.Context, id string) storageCandidate {
			if id == "timeout" {
				<-c.Done()
				return storageCandidate{}
			}
			if id == "again" {
				return storageCandidate{id, "a", 2}
			}
			return storageCandidate{id, id, 6}
		})
	if err != nil || len(got) != 3 {
		t.Fatalf("expected 3 good responses before peer deadline: %v %v", got, err)
	}
	caps := make([]uint64, len(got))
	for i, h := range got {
		caps[i] = h.slots
	}
	plan, err := policy.PlanStorage(9, caps)
	if err != nil || len(plan[0]) != 2 {
		t.Fatalf("wanted two copies for every shard: %v %v", plan, err)
	}
}

func TestUploadPoolBoundedSearch(t *testing.T) {
	ids := make([]string, 128)
	for i := range ids {
		ids[i] = fmt.Sprint(i)
	}
	var calls, active, peak atomic.Int64
	got, err := probeUploadPool(context.Background(), 100, "owner", ids, nil,
		func(c context.Context, id string) storageCandidate {
			n := active.Add(1)
			defer active.Add(-1)
			for prev := peak.Load(); n > prev; prev = peak.Load() {
				if peak.CompareAndSwap(prev, n) {
					break
				}
			}
			calls.Add(1)
			time.Sleep(time.Millisecond)
			if id == "21" {
				return storageCandidate{id, id, 95}
			}
			return storageCandidate{id, id, 1}
		})
	if err != nil || calls.Load() != uploadProbeBudget || peak.Load() > uploadProbeWorkers ||
		len(got) != policy.MaxUploadHosts || got[0].slots != 95 || active.Load() != 0 {
		t.Fatalf("candidates=%v probes=%d peak=%d active=%d err=%v", got, calls.Load(), peak.Load(), active.Load(), err)
	}
}

func TestUploadPoolSpreadsMultishardFileAcrossFastProviders(t *testing.T) {
	ids := make([]string, 20)
	for i := range ids {
		ids[i] = fmt.Sprint(i)
	}
	hosts, err := probeUploadPool(context.Background(), 9, "owner", ids, nil,
		func(ctx context.Context, id string) storageCandidate { return storageCandidate{id, id, 12} })
	if err != nil || len(hosts) != policy.MaxUploadHosts {
		t.Fatalf("fast providers were excluded %v %v", hosts, err)
	}
}
