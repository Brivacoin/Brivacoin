package app

import (
	"context"
	"testing"
	"time"
)

func TestPriorityGovernsConcurrentFilesAndRecovers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var b bulkManager
	a, closeA := b.startFlow("a", "upload", 100, 0)
	defer closeA()
	c, closeC := b.startFlow("c", "upload", 100, 0)
	defer closeC()
	full := a.window()
	donePayment := b.priority.BeginPayment()
	if a.window() != 2 || c.window() != 2 {
		t.Fatal("wallet lane was not protected")
	}
	doneReward := b.priority.BeginReward()
	if a.window() != 1 || c.window() != 1 {
		t.Fatal("reward did not take precedence")
	}
	if err := a.acquire(ctx); err != nil {
		t.Fatal(err)
	}
	defer a.release()
	wait := make(chan error, 1)
	go func() { wait <- c.acquire(ctx) }()
	select {
	case <-time.After(25 * time.Millisecond):
	case <-wait:
		t.Fatal("a second file bypassed the shared reward limit")
	}
	doneReward()
	select {
	case err := <-wait:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("waiting document did not wake on priority change")
	}
	c.release()
	donePayment()
	b.priority.ObserveRound(5*time.Second, false)
	if a.window() != 2 {
		t.Fatal("slow round did not reduce admission")
	}
	b.priority.ObserveRound(25*time.Millisecond, false)
	if a.window() != full {
		t.Fatal("healthy control plane did not restore upload window")
	}
}
