package app

import (
	"context"
	"sync"
	"time"

	"brivacoin.local/ibr/pkg/p2p"
)

// Keep the control protocols independent of bulk work. Even several concurrent
// files can only read this many full shards from disk per direction at once.
const maxBulk = 8

type TransferSnapshot struct {
	Transport    string `json:"transport,omitempty"`
	Hosts        int    `json:"hosts,omitempty"`
	Acknowledged int64  `json:"acknowledged"`
	ReceiptRate  int64  `json:"receiptRate"`
	Direction    string `json:"direction"`
	Bytes        int64  `json:"bytes"`
	Total        int64  `json:"total"`
	Rate         int64  `json:"rate"`
	Target       int64  `json:"target"`
}

type bulkManager struct {
	priority p2p.Priority
	mu       sync.Mutex
	current  map[string]*bulkFlow
	up, down bulkSlots
}
type bulkFlow struct {
	priority *p2p.Priority
	mu       sync.Mutex
	TransferSnapshot
	slots               *bulkSlots
	width               int
	start, last, opened time.Time
	initial             int64
	peak, sampleBytes   int64
}

func (b *bulkManager) startFlow(id, direction string, total, done int64) (*bulkFlow, func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.current == nil {
		b.current = make(map[string]*bulkFlow)
	}
	now := time.Now()
	f := &bulkFlow{priority: &b.priority, TransferSnapshot: TransferSnapshot{Direction: direction, Bytes: done, Total: total, Acknowledged: done}, opened: now, initial: done, width: 6, slots: &b.up, start: now, last: now}
	if direction == "download" {
		f.slots = &b.down
	}
	b.current[id] = f
	return f, func() {
		b.mu.Lock()
		if b.current[id] == f {
			delete(b.current, id)
		}
		b.mu.Unlock()
	}
}

func (b *bulkManager) snapshots() map[string]TransferSnapshot {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.current) == 0 {
		return nil
	}
	out := make(map[string]TransferSnapshot, len(b.current))
	for k, f := range b.current {
		f.mu.Lock()
		r := f.TransferSnapshot
		if time.Since(f.last) > 3*time.Second {
			r.Rate = 0
		}
		if elapsed := time.Since(f.opened); r.Direction == "upload" && elapsed >= 100*time.Millisecond {
			r.ReceiptRate = int64(float64(r.Acknowledged-f.initial) / elapsed.Seconds())
		}
		out[k] = r
		f.mu.Unlock()
	}
	return out
}

// Measure useful ciphertext on the route the user is actually using. Avoid
// third-party speed tests, extra traffic and disclosing the participant's IP.
// The rolling peak decays so a route change does not pin the target forever.
// Probe for more throughput when spare streams may help. The target is a
// floor to aim for, never a cap. Do not strip headroom from control RPCs.
func (f *bulkFlow) sample(now time.Time, n int64) {
	f.Bytes = min(f.Total, f.Bytes+n)
	f.sampleBytes += n
	f.last = now
	d := now.Sub(f.start)
	if d < time.Second {
		return
	}
	measured := int64(float64(f.sampleBytes) / d.Seconds())
	old := f.Rate
	f.peak = max(measured, f.peak*97/100)
	// Aim at the whole recent peak. Never sleep or impose a byte-rate cap.
	// Back off on sustained regression, then probe again on stable samples.
	f.Target = f.peak
	switch {
	case old > 0 && measured*100 < old*75:
		f.width = max(4, f.width-1)
	case old == 0 || measured*100 >= old*95:
		f.width = min(maxBulk, f.width+1)
	}
	if old == 0 {
		f.Rate = measured
	} else {
		f.Rate = (old + measured*2) / 3
	}
	f.start = now
	f.sampleBytes = 0
}

// Count a replica once, after the receiving host returned its receipt.
// Bytes from a resumed transfer count towards completion, never current speed.
func (f *bulkFlow) acknowledge(n int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.Acknowledged = min(f.Total, f.Acknowledged+n)
}

func (f *bulkFlow) add(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sample(time.Now(), int64(n))
}
func (f *bulkFlow) window() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.priority.BulkWindow(f.width)
}

// Structural limit shared by every file in the same direction. The per-file
// probe window alone cannot protect a payment when many files start at once.
type bulkSlots struct {
	mu      sync.Mutex
	active  int
	changed chan struct{}
}

func (f *bulkFlow) acquire(ctx context.Context) error {
	slots := f.slots
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		slots.mu.Lock()
		window, priorityChanged, recovery := f.priority.BulkAdmission(maxBulk)
		if slots.active < window {
			slots.active++
			slots.mu.Unlock()
			return nil
		}
		if slots.changed == nil {
			slots.changed = make(chan struct{})
		}
		changed := slots.changed
		slots.mu.Unlock()
		var timeout <-chan time.Time
		if recovery > 0 {
			timeout = time.After(recovery)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		case <-priorityChanged:
		case <-timeout:
		}
	}
}
func (f *bulkFlow) release() {
	slots := f.slots
	slots.mu.Lock()
	defer slots.mu.Unlock()
	slots.active--
	if slots.changed != nil {
		close(slots.changed)
		slots.changed = nil
	}
}
