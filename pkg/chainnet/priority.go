package chainnet

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

type rpcLane uint8

const (
	bulkRPC rpcLane = iota
	rewardRPC
	paymentRPC
)

// The lane is derived from an existing request, never an untrusted priority
// field. In particular, a storage fee does not turn lease setup into a payment.
func requestLane(r request) rpcLane {
	switch r.Method {
	case "committee-member":
		if r.Organizer != nil {
			return rewardRPC
		}
	case "committee-sample", "committee-capacity", "committee-prepare", "committee-accept", "committee-commit":
		// Closing an already-started ballot is always critical, including
		// recovery of an accepted payment before the next proof round.
		return rewardRPC
	case "submit", "committee-submit":
		if r.Transaction == nil || r.Transaction.Kind == ledger.Transfer || r.Transaction.Kind == ledger.PrivateDelivery || r.Transaction.Kind == ledger.PriceVote {
			return paymentRPC
		}
	case "welcome", "lookup-contact", "announce-contact", "contact", "mail-capacity", "mail-receipt", "mail-recall", "recall-parcel":
		return paymentRPC
	}
	return bulkRPC
}

func (s *Service) laneProtocol(lane rpcLane) protocol.ID {
	switch lane {
	case rewardRPC:
		return s.protocol + "/round"
	case paymentRPC:
		return s.protocol + "/wallet"
	default:
		return s.protocol
	}
}

type walletPriorityKey struct{}

// WithWalletPriority reserves wallet streams for the bounded ledger and voter
// lookups preceding a payment. Storage requests never inherit that priority.
func WithWalletPriority(ctx context.Context) context.Context {
	return context.WithValue(ctx, walletPriorityKey{}, true)
}

func walletLookup(req request) bool {
	return req.Method == "committee-member" && req.Organizer == nil || req.Method == "blocks" || req.Method == "block-page"
}

func allowedLane(lane rpcLane, req request) bool {
	return lane == bulkRPC || requestLane(req) == lane || lane == paymentRPC && walletLookup(req)
}

func (s *Service) protocolsFor(ctx context.Context, req request) []protocol.ID {
	lane := requestLane(req)
	if walletLookup(req) && ctx.Value(walletPriorityKey{}) == true {
		lane = paymentRPC
	}
	if lane != bulkRPC && s.Ledger.Config().IsCommittee() {
		// Negotiate once. The last choice is a 0.7.2 peer, never a replay
		// of a request that might already have been processed.
		return []protocol.ID{s.laneProtocol(lane), s.protocol}
	}
	return []protocol.ID{s.protocol}
}

type laneBudget struct {
	active chan struct{}
	byPeer map[peer.ID]int
}

func (s *Service) initPriorityLanes() {
	for _, lane := range []rpcLane{rewardRPC, paymentRPC} {
		s.lanes[lane] = laneBudget{make(chan struct{}, 4), make(map[peer.ID]int)}
		s.Node.Host().SetStreamHandler(s.laneProtocol(lane), s.handle)
	}
}

func (s *Service) budgetFor(p protocol.ID) (rpcLane, laneBudget) {
	for _, lane := range []rpcLane{rewardRPC, paymentRPC} {
		if p == s.laneProtocol(lane) {
			return lane, s.lanes[lane]
		}
	}
	return bulkRPC, laneBudget{s.semaphore, s.inflight}
}

// Exactly one proposer mutates a local tip at a time. A waiting settlement
// takes the next turn before new transactions. Never interrupt a ballot that
// might already have been accepted, and never queue forever after cancellation.
type coordinatorGate struct {
	lastAttempt    atomic.Uint64 // slot + 1, zero means no live preview attempt
	mu             sync.Mutex
	held           bool
	waitingRewards int
	changed        chan struct{}
}

func (g *coordinatorGate) notify() {
	if g.changed != nil {
		close(g.changed)
		g.changed = nil
	}
}

func (g *coordinatorGate) acquire(ctx context.Context, reward bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if reward {
		g.waitingRewards++
		defer func() { g.waitingRewards--; g.notify() }()
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !g.held && (reward || g.waitingRewards == 0) {
			g.held = true
			return nil
		}
		if g.changed == nil {
			g.changed = make(chan struct{})
		}
		changed := g.changed
		g.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
		}
		g.mu.Lock()
	}
}

// Retain the starter's non-blocking admission until the first quorum exists.
func (g *coordinatorGate) TryLock() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.held || g.waitingRewards != 0 {
		return false
	}
	g.held = true
	return true
}
func (g *coordinatorGate) Unlock() {
	g.mu.Lock()
	g.held = false
	g.notify()
	g.mu.Unlock()
}

// Ten-second preview slots tolerate a slower third vault on a hotspot. Both
// roster discovery and report collection stop early if everyone replies.
// Reserve the last portion of the interval for the two voting phases.
func rewardGrace(cfg ledger.Config, now time.Time) time.Duration {
	interval := time.Duration(cfg.SlotSeconds()) * time.Second
	phase := now.Sub(time.Unix(cfg.GenesisTime, 0)) % interval
	return max(150*time.Millisecond, min(2*time.Second, (interval-phase-3*time.Second)/2))
}

var errCapacityQuorum = errors.New("waiting for capacity report quorum")
