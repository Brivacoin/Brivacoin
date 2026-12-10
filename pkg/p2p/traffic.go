package p2p

import (
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/metrics"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
)

// The desktop shows aggregate traffic. Do not retain per-peer identifiers or
// unbounded protocol maps to produce these totals.
type nodeTraffic struct{ received, sent atomic.Int64 }

func (t *nodeTraffic) LogSentMessage(n int64)                              { t.sent.Add(n) }
func (t *nodeTraffic) LogRecvMessage(n int64)                              { t.received.Add(n) }
func (*nodeTraffic) LogSentMessageStream(int64, protocol.ID, peer.ID)      {}
func (*nodeTraffic) LogRecvMessageStream(int64, protocol.ID, peer.ID)      {}
func (*nodeTraffic) GetBandwidthForPeer(peer.ID) metrics.Stats             { return metrics.Stats{} }
func (*nodeTraffic) GetBandwidthForProtocol(protocol.ID) metrics.Stats     { return metrics.Stats{} }
func (*nodeTraffic) GetBandwidthByPeer() map[peer.ID]metrics.Stats         { return nil }
func (*nodeTraffic) GetBandwidthByProtocol() map[protocol.ID]metrics.Stats { return nil }
func (*nodeTraffic) TrimIdle(time.Time)                                    {}
func (t *nodeTraffic) Reset()                                              { t.received.Store(0); t.sent.Store(0) }
func (t *nodeTraffic) GetBandwidthTotals() metrics.Stats {
	return metrics.Stats{TotalIn: t.received.Load(), TotalOut: t.sent.Load()}
}

// Traffic returns cumulative peer stream bytes received and sent by this node instance.
func (n *Node) Traffic() (int64, int64) {
	return n.traffic.received.Load(), n.traffic.sent.Load()
}
