package app

import (
	"cmp"
	"slices"
	"sync"
	"time"

	"brivacoin.local/ibr/pkg/p2p"
)

// Keep only a short, local history of completed transfers. Preserve random
// discovery order within equal classes and keep untested peers eligible.
// One slow route does not penalize a peer on a different transport.
type hostPerformance struct {
	mu   sync.Mutex
	seen map[string]hostSample
}
type hostSample struct {
	at   time.Time
	cost time.Duration
}

func (h *hostPerformance) note(route, id string, size int64, t p2p.ShardTiming, err error) {
	if size <= 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.seen == nil {
		h.seen = make(map[string]hostSample)
	}
	now := time.Now()
	key := route + "/" + id
	old, ok := h.seen[key]
	if len(h.seen) >= 128 && !ok {
		var oldest string
		for k, v := range h.seen {
			if oldest == "" || v.at.Before(h.seen[oldest].at) {
				oldest = k
			}
		}
		delete(h.seen, oldest)
	}
	// Estimate setup latency plus the delivered time per MiB. Bound the effect
	// of tiny receipts and do not count writes until the holder acknowledges.
	cost := t.Open + t.Admission + time.Duration(float64(t.Write+t.Receipt)*float64(1<<20)/float64(max(65536, size)))
	if err != nil {
		cost = time.Minute
	} else if ok && now.Sub(old.at) < 10*time.Minute && old.cost < time.Minute {
		cost = (cost*2 + old.cost) / 3
	}
	h.seen[key] = hostSample{now, cost}
}
func (h *hostPerformance) rank(route string, ids []string) {
	if len(ids) < 2 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	score := func(id string) time.Duration {
		v, ok := h.seen[route+"/"+id]
		if !ok || now.Sub(v.at) > 10*time.Minute {
			return time.Second
		}
		return v.cost
	}
	slices.SortStableFunc(ids, func(a, b string) int { return cmp.Compare(score(a), score(b)) })
}
