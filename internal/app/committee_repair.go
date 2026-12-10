package app

import (
	"bytes"
	"context"
	"errors"
	"hash/crc32"
	"slices"
	"time"

	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/repair"
	"brivacoin.local/ibr/pkg/rewards"
)

// The owner signs changes to placement. The original locations remain usable
// for downloads until the replacement host acknowledges a verified copy.
func (s *Service) committeeOwnerRepairs(ctx context.Context, health map[string]policy.RepairObservation, now time.Time) {
	owner := s.wallet.Address()
	ids := map[string]bool{}
	var files []string
	s.mu.Lock()
	for id, f := range s.files {
		if f.Puzzle || f.Deletion != nil || f.QueuedUpload || f.PendingUpload != nil || f.NeedsQuote || !s.ledger.StoragePaidBy(f.Lease.ID, owner) || f.Lease.EndSlot <= s.currentSlot(now) {
			continue
		}
		files = append(files, id)
		for _, host := range f.Lease.StandbyPeers {
			ids[host] = true
		}
		for _, a := range f.Lease.Assignments {
			ids[a.PeerID] = true
		}
	}
	s.mu.Unlock()
	if len(files) == 0 || len(ids) > 256 {
		clear(health)
		return
	}
	discovery, cancel := context.WithTimeout(ctx, 5*time.Second)
	peers, _ := s.node.Discover(discovery)
	cancel()
	for _, p := range peers {
		if len(ids) >= 256 {
			break
		}
		ids[p.ID.String()] = true
	}
	delete(ids, s.node.ID())
	observed := s.repairPeers(ctx, ids)
	if ctx.Err() != nil {
		return
	}
	for id := range health {
		if !ids[id] {
			delete(health, id)
		}
	}
	for id, p := range observed {
		health[id] = policy.ObserveRepairHeartbeat(health[id], now, p.online)
	}
	// Give every file one attempt before continuing an active repair. Only
	// successful progress can re-enter this bounded round. Observe host
	// availability afresh next minute rather than spinning on failed jobs.
	for pass := 0; pass < 8 && len(files) > 0; pass++ {
		more := make([]string, 0, len(files))
		for _, id := range files {
			if ctx.Err() != nil {
				return
			}
			lock := &s.fileWork[crc32.ChecksumIEEE([]byte(id))%uint32(len(s.fileWork))]
			if !lock.TryLock() {
				continue
			}
			s.mu.Lock()
			f, ok := s.files[id]
			s.mu.Unlock()
			if ok && !f.Puzzle && f.Deletion == nil && !f.QueuedUpload && f.PendingUpload == nil && !f.NeedsQuote && s.ledger.StoragePaidBy(f.Lease.ID, owner) && f.Lease.EndSlot > s.currentSlot(time.Now()) {
				revision := f.Lease.Revision
				wasPending := f.RepairTarget != nil || f.RevisionPending
				err := s.committeeRepairFile(ctx, &f, observed, health, now)
				if err != nil {
					if ctx.Err() == nil {
						s.log("Replica repair pending: " + err.Error())
					}
				} else if !f.RevisionPending && f.RepairTarget == nil && (wasPending || revision != f.Lease.Revision) {
					more = append(more, id)
				}
			}
			lock.Unlock()
		}
		files = more
	}
}

func (s *Service) committeeRepairFile(ctx context.Context, f *fileRecord, peers map[string]repairPeer, health map[string]policy.RepairObservation, now time.Time) error {
	if f.Puzzle {
		return nil // Puzzle fragments must never be expanded into whole-file replicas.
	}
	if f.RevisionPending {
		s.submitRevision(ctx, f)
		return nil
	}
	if f.RepairTarget == nil {
		if changed, err := s.adoptStandby(ctx, f, peers); err != nil || changed {
			return err
		}
		jobs, err := planDelegatedRepair(rewards.RepairLease{ID: f.Lease.ID, Owner: f.Lease.Owner(), Assignments: f.Lease.Assignments}, peers, health, now)
		if err != nil || len(jobs) == 0 {
			return err
		}
		job := jobs[0]
		next := f.Lease
		next.Assignments = slices.Clone(f.Lease.Assignments)
		if job.action.Replace != "" {
			at := slices.IndexFunc(next.Assignments, func(a rewards.Assignment) bool { return a.PeerID == job.action.Replace && a.Hash == job.target.Hash })
			if at < 0 {
				return errors.New("repair target missing from current lease")
			}
			next.Assignments[at] = job.target
		} else {
			next.Assignments = append(next.Assignments, job.target)
		}
		next.Revision++
		if err := next.Sign(s.cfg.Network.Ledger, s.wallet); err != nil {
			return err
		}
		f.Lease = next
		f.RepairTarget = &job.target
		if err := s.storeRecord(*f); err != nil {
			return err
		}
	}
	target := *f.RepairTarget
	if err := s.rpc.Revise(ctx, "", f.Lease); err != nil {
		return err
	}
	// The per-file journal retains the signed revision across restarts. Retrying
	// this exact owner approval cannot create a new fee or change another file.
	loc := slices.IndexFunc(f.Placements, func(p repair.Placement) bool { return p.Hash == target.Hash })
	if loc < 0 {
		return errors.New("repair ciphertext absent from catalog")
	}
	data, err := s.node.Fetch(ctx, target.Hash, f.Placements[loc].Replicas)
	if err != nil {
		return err
	}
	if uint32(len(data)) != target.Size || proof.MerkleRoot(data) != target.Root {
		return errors.New("repair source integrity mismatch")
	}
	if _, err = s.node.PutForLease(ctx, target.PeerID, data, f.Lease.ID); err != nil {
		return err
	}
	check, err := s.node.ReadReplica(ctx, target.PeerID, target.Hash)
	if err != nil || !bytes.Equal(check, data) {
		return errors.New("waiting for verified read-back from replacement host")
	}
	var replicas []p2p.Replica
	for _, a := range f.Lease.Assignments {
		if a.Hash == target.Hash {
			replicas = append(replicas, p2p.Replica{PeerID: a.PeerID, Addresses: a.Addresses})
		}
	}
	f.Placements = slices.Clone(f.Placements)
	f.Placements[loc].Replicas = replicas
	f.Placements[loc].Copies = len(replicas)
	f.RepairTarget = nil
	// Never schedule more new slots than the current heartbeat advertised.
	// Each actual write is also checked against live capacity at the host.
	if peer := peers[target.PeerID]; peer.free > 0 {
		peer.free--
		peers[target.PeerID] = peer
	}
	return s.storeRecord(*f)
}
