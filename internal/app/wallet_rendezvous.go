package app

import (
	"context"
	"time"

	"brivacoin.local/ibr/internal/onion"
	"brivacoin.local/ibr/internal/sharedprofile"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/policy"
)

func walletRendezvousEnabled(cfg NetworkConfig) bool {
	return cfg.Transport == sharedprofile.TorMesh || (cfg.Transport == sharedprofile.TorRelay && policy.IsPublicBeta(cfg.Ledger.ChainID))
}

// The normal pinned-relay and wallet services remain available while Tor is
// publishing this participant's own introduction, or restarting after failure.
func (s *Service) participantRendezvous(ctx context.Context, node *p2p.Node) {
	target, err := node.ParticipantTarget()
	if err != nil {
		s.log("Wallet meeting point unavailable.")
		return
	}
	torDir := s.dir
	for ctx.Err() == nil {
		point, err := onion.StartParticipant(ctx, torDir, target)
		if err == nil {
			run, stop := context.WithCancel(ctx)
			go func() {
				select {
				case <-point.Done():
					stop()
				case <-run.Done():
				}
			}()
			_ = node.RunWalletContacts(run, point.Hostname, point)
			stop()
			point.Close()
		}
		if ctx.Err() != nil {
			return
		}
		s.log("Wallet meeting point interrupted. Retrying through Tor.")
		timer := time.NewTimer(15 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
