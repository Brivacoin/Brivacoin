package p2p

import (
	"context"
	"io"
	"sync"
	"time"
)

// Priority coordinates only the local node's bulk senders. Control work never
// acquires a data slot or waits for an in-flight ciphertext body to drain.
type Priority struct {
	mu                sync.Mutex
	rewards, payments int
	changed           chan struct{}
	slowUntil         time.Time
}

func (n *Node) SetPriority(p *Priority) { n.priority.Store(p) }

func (p *Priority) signalLocked() {
	if p.changed != nil {
		close(p.changed)
		p.changed = nil
	}
}

func (p *Priority) begin(counter *int) func() {
	p.mu.Lock()
	*counter++
	p.signalLocked()
	p.mu.Unlock()
	return func() {
		p.mu.Lock()
		*counter--
		p.signalLocked()
		p.mu.Unlock()
	}
}

func (p *Priority) BeginReward() func()  { return p.begin(&p.rewards) }
func (p *Priority) BeginPayment() func() { return p.begin(&p.payments) }

// Slow control round trips leave the next few seconds in recovery. A normal
// round immediately restores full throughput when no priority work remains.
func (p *Priority) ObserveRound(elapsed time.Duration, failed bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if failed || elapsed >= 3*time.Second {
		p.slowUntil = time.Now().Add(4 * time.Second)
	} else {
		p.slowUntil = time.Time{}
	}
	p.signalLocked()
}

func (p *Priority) limitLocked(maximum int) int {
	switch {
	case p.rewards > 0:
		return 1
	case p.payments > 0 || time.Now().Before(p.slowUntil):
		return min(2, maximum)
	default:
		return maximum
	}
}

func (p *Priority) BulkWindow(maximum int) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.limitLocked(maximum)
}

// BulkAdmission allows a blocked file to wake on a controller change even
// when all other files are still waiting for remote acknowledgements.
func (p *Priority) BulkAdmission(maximum int) (int, <-chan struct{}, time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.changed == nil {
		p.changed = make(chan struct{})
	}
	var recovery time.Duration
	if p.rewards == 0 && p.payments == 0 {
		recovery = time.Until(p.slowUntil)
	}
	return p.limitLocked(maximum), p.changed, recovery
}

// Yield at a bounded payload boundary, including on the serving side of a
// download. Wake immediately when the control work completes. A stalled peer
// must not pause an accepted shard indefinitely or change its wire framing.
func (p *Priority) yield(ctx context.Context) error {
	p.mu.Lock()
	var delay time.Duration
	switch {
	case p.rewards > 0:
		delay = 35 * time.Millisecond
	case p.payments > 0:
		delay = 10 * time.Millisecond
	case time.Now().Before(p.slowUntil):
		delay = 4 * time.Millisecond
	default:
		p.mu.Unlock()
		return ctx.Err()
	}
	if p.changed == nil {
		p.changed = make(chan struct{})
	}
	changed := p.changed
	p.mu.Unlock()
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-changed:
	case <-timer.C:
	}
	return ctx.Err()
}

func (n *Node) writeBulk(ctx context.Context, w io.Writer, data []byte, onBytes func(int)) error {
	p := n.priority.Load()
	if p == nil {
		return writePayload(w, data, onBytes)
	}
	for len(data) > 0 {
		if err := p.yield(ctx); err != nil {
			return err
		}
		size := min(progressChunk, len(data))
		if err := writePayload(w, data[:size], onBytes); err != nil {
			return err
		}
		data = data[size:]
	}
	return nil
}

// WriteAttachment transfers an already paid encrypted envelope in bounded
// pieces on its existing stream. It never changes the signed bytes or headers.
func (n *Node) WriteAttachment(ctx context.Context, w io.Writer, data []byte) error {
	return n.writeBulk(ctx, w, data, nil)
}

// BeginMessage gives a short, already authenticated delivery foreground
// priority for the duration of the wire write. No network wait holds a lock.
func (n *Node) BeginMessage() func() {
	if p := n.priority.Load(); p != nil {
		return p.BeginPayment()
	}
	return func() {}
}
