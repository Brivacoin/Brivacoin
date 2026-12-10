package app

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"path/filepath"
	"time"

	"brivacoin.local/ibr/internal/onion"
	"brivacoin.local/ibr/pkg/launchproof"
	"brivacoin.local/ibr/pkg/ledger"
)

func (s *Service) launchDiskReady(hour uint64) bool {
	cfg := s.cfg.Network.Ledger
	if !cfg.PairNetwork() {
		return s.vault.ReservedBytes() > 0
	}
	challenge := sha256.Sum256(binary.BigEndian.AppendUint64([]byte(ledger.GenesisID(cfg)), hour))
	n, _ := s.vault.SampleReservation(challenge)
	return n >= ledger.MinimumPairBytes
}

// One worker owns each post-launch journal. A Vault only starts a new
// timestamp client when its active signing seat sees a stalled chain. It
// never grants a reward locally or contacts a service over a direct socket.
func (s *Service) maintainGap(ctx context.Context) {
	cfg := s.cfg.Network.Ledger
	signer := s.wallet
	key := signer.PublicKey()
	var j *launchproof.Journal
	var retry time.Time
	var lastPending int
	runPeriodic(ctx, 10*time.Second, func() {
		if !s.rpc.ActiveValidator() {
			return
		}
		closed, _, _ := s.ledger.LaunchProgress()
		if !closed {
			return
		}
		now := time.Now()
		n, window := launchWindow(cfg.GenesisTime, now)
		next, cutoff := s.ledger.GapProgress()
		if j == nil {
			var err error
			j, err = launchproof.Open(filepath.Join(s.dir, "gap-v1"), ledger.GenesisID(cfg), cfg.GenesisTime, key, s.wallet.Address())
			if err != nil {
				s.launchStatus("Unable to read the local gap journal. Preserve its backup.")
				return
			}
		}
		// Finish a started interval even if the quorum returns right at the
		// UTC boundary. A surviving checkpoint alone is never redeemable.
		finishing := window && n > next && j.Has(n-1) && s.ledger.GapEligible(n-1, key)
		stalled := now.Sub(s.ledger.LastSettlementTime()) > 60*time.Second
		if window && n >= next && !j.Has(n) && (finishing || stalled) && !now.Before(retry) {
			retry = now.Add(20 * time.Second)
			if !s.launchDiskReady(n) || j.Prepare() != nil {
				s.launchStatus("Cannot verify the reserved container")
				return
			}
			deadline := time.Unix(cfg.GenesisTime+int64(n)*3600, 0).Add(launchproof.Window)
			attempt, cancel := context.WithDeadline(ctx, deadline)
			client, stop, err := onion.StartLaunchClient(attempt, s.dir)
			if err == nil {
				err = j.Capture(attempt, client, n, signer)
				stop()
			}
			cancel()
			if err != nil {
				s.launchStatus("UTC checkpoint unavailable. Waiting for the next attempt.")
				return
			}
			s.launchStatus("UTC checkpoint recorded. Waiting for a complete hour.")
		}
		observed := j.Hours(next, min(n, ledger.TerminalRewardSlots))
		hours := observed[:0]
		for _, h := range observed {
			if s.ledger.GapEligible(h, key) {
				hours = append(hours, h)
			}
		}
		if len(hours) == 0 {
			if err := j.ReleaseConsumed(next, cutoff); err != nil {
				s.launchStatus("Gap confirmed. Check temporary evidence cleanup in gap-v1.")
				return
			}
			if lastPending > 0 {
				s.launchStatus("Gap accounting reconciled with the certified ledger.")
			}
			lastPending = 0
			return
		}
		lastPending = len(hours)
		s.publishProvisional(hours, "Checking hours without certified activity")
		if s.node.Peers() == 0 || hours[0] >= cutoff {
			return
		}
		end := hours[0] + 1
		for _, h := range hours[1:] {
			if h != end || h >= cutoff || end-hours[0] >= launchproof.PageHours {
				break
			}
			end++
		}
		page, err := j.Pending(hours[0], end)
		if err != nil || page.Empty() {
			return
		}
		attempt, cancel := context.WithTimeout(ctx, 40*time.Second)
		defer cancel()
		if err = s.rpc.SettleGap(attempt, page); err != nil && ctx.Err() == nil {
			s.log("Provisional gap pending: " + err.Error())
		}
	})
}
