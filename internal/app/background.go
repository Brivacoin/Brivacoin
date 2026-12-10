package app

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/repair"
	"brivacoin.local/ibr/pkg/rewards"
)

// A slow lease fetch or ledger catch-up must never postpone a reward round.
// Each worker is single-flight; a slow iteration naturally coalesces ticks.
func runPeriodic(ctx context.Context, interval time.Duration, work func()) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		work()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Service) background(ctx context.Context) {
	defer s.wg.Done()
	var workers sync.WaitGroup
	defer workers.Wait()
	cfg := s.cfg.Network.Ledger
	interval := 30 * time.Second
	if cfg.IsLab() {
		interval = 2 * time.Second
	}
	if cfg.IsCommittee() && s.engine != nil {
		if cfg.Rotating() {
			if cfg.PairNetwork() {
				workers.Go(func() { s.maintainGap(ctx) })
			}
			workers.Go(func() { s.maintainCommittee(ctx) })
			workers.Go(func() { s.maintainSanctions(ctx) })
		}
		workers.Go(func() {
			runPeriodic(ctx, 3*interval, func() {
				if s.node.Peers() == 0 {
					return
				}
				attempt, cancel := context.WithTimeout(ctx, 20*time.Second)
				defer cancel()
				if err := s.rpc.SyncCommitteeLeases(attempt); err != nil && ctx.Err() == nil {
					s.log("Lease synchronization pending: " + err.Error())
				}
			})
		})
		workers.Go(func() {
			runPeriodic(ctx, interval, func() {
				if s.node.Peers() == 0 {
					return
				}
				if cfg.Rotating() && !s.rpc.ActiveValidator() {
					return
				}
				slot, ready := rewards.LatestCompletedSlot(cfg, time.Now())
				if !ready || !s.ledger.RewardDue(slot) || (!cfg.PairNetwork() && !s.rpc.SharedCapacityEnabled() && !s.engine.HasLabWork() && !s.ledger.PriceWindowTransitionDue(slot) && !s.ledger.HourlyCloseDue(slot)) {
					return
				}
				budget := 40 * time.Second
				if pending, _ := s.rpc.SoloPending(); s.rpc.UploadReservationsEnabled() && pending == 0 {
					budget = time.Duration(cfg.SlotSeconds()) * time.Second
				}
				attempt, cancel := context.WithTimeout(ctx, budget)
				defer cancel()
				finish := s.bulk.priority.BeginReward()
				started := time.Now()
				err := s.rpc.SettleCommitteeStorage(attempt)
				elapsed := time.Since(started)
				s.bulk.priority.ObserveRound(elapsed, err != nil)
				finish()
				if err != nil && ctx.Err() == nil {
					s.log("Committee settlement pending: " + err.Error())
				}
			})
		})
	}
	workers.Go(func() {
		address := s.wallet.Address()
		nonce := s.ledger.Nonce(address)
		var seen uint64
		runPeriodic(ctx, 500*time.Millisecond, func() {
			height := s.ledger.Height()
			if height == seen {
				return
			}
			seen = height
			if current := s.ledger.Nonce(address); current != nonce {
				nonce = current
				s.notifyStorageQueue()
			}
			s.recordPayouts()
		})
	})
	var lastSyncError string
	iteration := 0
	runPeriodic(ctx, interval, func() {
		if s.engine != nil && !cfg.IsCommittee() {
			s.tickSigner(ctx, time.Now())
		} else {
			poll, cancel := context.WithTimeout(ctx, 25*time.Second)
			_, err := s.rpc.SyncAvailable(poll, s.cfg.Network.AuthorityPeerID)
			cancel()
			s.mu.Lock()
			s.meshSyncOK = err == nil
			s.mu.Unlock()
			if err != nil && ctx.Err() == nil && err.Error() != lastSyncError {
				lastSyncError = err.Error()
				s.log("Ledger synchronization pending: " + lastSyncError)
			} else if err == nil && lastSyncError != "" {
				lastSyncError = ""
				s.log("Ledger synchronized with a peer.")
			}
		}
		if !cfg.IsLab() && iteration%4 == 0 && ctx.Err() == nil && s.op.TryLock() {
			s.repairFiles(ctx)
			s.op.Unlock()
		}
		iteration++
	})
}

func (s *Service) tickSigner(ctx context.Context, now time.Time) {
	cfg := s.cfg.Network.Ledger
	slot, ready := rewards.LatestCompletedSlot(cfg, now)
	state := s.ledger.Snapshot()
	if !ready || (state.HasBlocks && slot <= state.LastSlot) {
		return
	}
	if cfg.IsLab() && !s.engine.HasLabWork() {
		if !policy.IsPublicBeta(cfg.ChainID) || !s.ledger.PriceWindowTransitionDue(slot) {
			return
		}
	}
	result, err := s.engine.Tick(ctx, now)
	if err != nil {
		if ctx.Err() == nil {
			s.log("Proof round deferred: " + err.Error())
		}
		return
	}
	s.log(fmt.Sprintf("Proof/settlement block confirmed: %d verified bytes; %d pending payments.", result.VerifiedBytes, result.DeferredTransactions))
}

func (s *Service) recordPayouts() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ledger == nil || s.wallet == nil {
		return
	}
	height := s.ledger.Height()
	if s.reportedHeight == 0 && height > 100 {
		s.reportedHeight = height - 100
	}
	for h := s.reportedHeight + 1; h <= height; h++ {
		b, ok := s.ledger.BlockAt(h)
		if !ok {
			break
		}
		address := s.wallet.Address()
		// Use the replay-validated credit record, including consensus fractional
		// carries. Recomputing percentages from a block alone loses that state.
		credits, ok := s.ledger.PayoutsAt(h)
		if !ok {
			break
		}
		amount := credits[address]
		if amount > 0 {
			timestamp := time.Unix(s.cfg.Network.Ledger.GenesisTime+int64(b.Slot+1)*s.cfg.Network.Ledger.SlotSeconds(), 0).UTC().Format(time.RFC3339)
			detail := fmt.Sprintf("Confirmed block #%d · proof rewards and storage fees", b.Height)
			s.payouts = append(s.payouts, Payout{timestamp, ledger.FormatAmount(amount), detail})
		}
	}
	s.reportedHeight = height
	if len(s.payouts) > 100 {
		s.payouts = s.payouts[len(s.payouts)-100:]
	}
}

// repairFiles runs only while the owner node is online. Polling gaps reset the
// offline timer; a sleeping owner cannot infer continuous remote downtime.
func (s *Service) repairFiles(ctx context.Context) {
	if s.cfg.Network.Ledger.IsCommittee() {
		return
	}
	s.mu.Lock()
	records := make([]fileRecord, 0, len(s.files))
	for _, f := range s.files {
		records = append(records, f)
	}
	s.mu.Unlock()
	owner := s.wallet.Address()
	manager := repair.Manager{Tracker: s.tracker, ProbeTimeout: 3 * time.Second}
	for _, f := range records {
		if ctx.Err() != nil {
			return
		}
		if f.Puzzle || f.Deletion != nil || f.Lease.AutoRepair || f.PendingUpload != nil || f.Lease.EndSlot <= s.currentSlot(time.Now()) || (!s.ledger.StoragePaidBy(f.Lease.ID, owner) && !f.Bootstrap) {
			continue
		}
		// Finish an already-signed revision before creating another revision. Both
		// server and client tolerate a lost acknowledgement of an accepted revision.
		if f.RevisionPending && !s.submitRevision(ctx, &f) {
			continue
		}
		probeCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		updated, report, err := manager.Check(probeCtx, s.node, f.Placements, time.Now())
		cancel()
		if err != nil {
			if ctx.Err() == nil {
				s.log("Replica checks pending: " + err.Error())
			}
			continue
		}
		if report.Repaired > 0 {
			f.Placements = updated
			f.PlacementsDirty = true
			if err = s.storeRecord(f); err != nil {
				s.log("Could not persist repaired locations: " + err.Error())
				return
			}
			s.log(fmt.Sprintf("Repaired %d ciphertext replicas after 48 hours of observed downtime.", report.Repaired))
		}
		// This durable flag also retries identity lookups when a repair succeeded
		// but a holder was briefly unreachable while constructing the amendment.
		if f.PlacementsDirty {
			original := map[string]rewards.Assignment{}
			for _, a := range f.Lease.Assignments {
				original[a.Hash] = a
			}
			var next []rewards.Assignment
			complete := true
			for _, p := range f.Placements {
				base, ok := original[p.Hash]
				if !ok {
					complete = false
					break
				}
				for _, r := range p.Replicas {
					lookup, stop := context.WithTimeout(ctx, 15*time.Second)
					binding, e := s.rpc.GetIdentity(lookup, r.PeerID)
					stop()
					if e != nil {
						complete = false
						break
					}
					a := base
					a.PeerID = r.PeerID
					a.Address = binding.Address()
					a.Addresses = r.Addresses
					next = append(next, a)
				}
				if !complete {
					break
				}
			}
			if complete {
				f.Lease.Assignments = next
				f.Lease.Revision++
				if err = f.Lease.Sign(s.cfg.Network.Ledger, s.wallet); err != nil {
					s.log("Could not sign repaired lease: " + err.Error())
					continue
				}
				f.PlacementsDirty = false
				f.RevisionPending = true
				if err = s.storeRecord(f); err != nil {
					s.log("Could not persist repair amendment: " + err.Error())
					return
				}
				s.submitRevision(ctx, &f)
			}
		}
		if len(report.Degraded) > 0 {
			s.log("Some shards still have insufficient online replacements.")
		}
	}
	if err := s.tracker.Save(filepath.Join(s.dir, "uptime.json")); err != nil && ctx.Err() == nil {
		s.log("Uptime observations could not be saved: " + err.Error())
	}
}

func (s *Service) storeRecord(f fileRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old, existed := s.files[f.ID]
	s.files[f.ID] = f
	if err := s.saveCatalogLocked(); err != nil {
		if existed {
			s.files[f.ID] = old
		} else {
			delete(s.files, f.ID)
		}
		return err
	}
	return nil
}

func (s *Service) submitRevision(ctx context.Context, f *fileRecord) bool {
	updateCtx, stop := context.WithTimeout(ctx, 30*time.Second)
	err := s.rpc.Revise(updateCtx, s.cfg.Network.AuthorityPeerID, f.Lease)
	stop()
	if err != nil {
		if ctx.Err() == nil {
			s.log("Repaired lease update pending: " + err.Error())
		}
		return false
	}
	f.RevisionPending = false
	if err = s.storeRecord(*f); err != nil {
		s.log("Repaired lease saved remotely; local persistence needs retry: " + err.Error())
		return false
	}
	return true
}
