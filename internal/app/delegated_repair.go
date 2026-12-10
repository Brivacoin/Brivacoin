package app

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/proof"
	"brivacoin.local/ibr/pkg/rewards"
)

type repairJob struct {
	lease  string
	action policy.RepairAction
	target rewards.Assignment
}

func (s *Service) delegatedRepairLoop(ctx context.Context) {
	defer s.wg.Done()
	ticker := time.NewTicker(policy.RepairHeartbeat)
	defer ticker.Stop()
	health := map[string]policy.RepairObservation{}
	for {
		select {
		case <-ctx.Done():
			return
		case tick := <-ticker.C:
			round, cancel := context.WithTimeout(ctx, policy.RepairHeartbeat)
			now := tick.UTC().Truncate(policy.RepairHeartbeat)
			if s.cfg.Network.Ledger.IsCommittee() {
				s.committeeOwnerRepairs(round, health, now)
			} else {
				s.delegatedRepairRound(round, health, now)
			}
			cancel()
		}
	}
}

type repairPeer struct {
	id     string
	wallet string
	free   uint64
	online bool
}

func (s *Service) repairPeers(ctx context.Context, ids map[string]bool) map[string]repairPeer {
	tasks := make(chan string, len(ids))
	results := make(chan repairPeer, len(ids))
	for id := range ids {
		tasks <- id
	}
	close(tasks)
	var workers sync.WaitGroup
	for range 8 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for id := range tasks {
				if ctx.Err() != nil {
					return
				}
				probe, cancel := context.WithTimeout(ctx, 4*time.Second)
				item := repairPeer{id: id}
				if err := s.node.Probe(probe, id); err == nil {
					item.online = true
					binding, err := s.rpc.GetIdentity(probe, id)
					if err == nil {
						item.wallet = binding.Address()
						item.free, _ = s.rpc.FreeSlots(probe, id)
					}
				}
				cancel()
				results <- item
			}
		}()
	}
	workers.Wait()
	close(results)
	peers := make(map[string]repairPeer, len(ids))
	for result := range results {
		peers[result.id] = result
	}
	return peers
}

func (s *Service) delegatedRepairRound(ctx context.Context, health map[string]policy.RepairObservation, now time.Time) {
	leases := s.engine.RepairableLeases()
	if len(leases) == 0 {
		clear(health)
		return
	}
	// Keep routes for existing holders even if discovery is temporarily unavailable.
	ids := map[string]bool{s.node.ID(): true}
	for _, lease := range leases {
		for _, a := range lease.Assignments {
			ids[a.PeerID] = true
		}
	}
	if len(ids) > 256 {
		s.log("Repair observer reached its host limit.")
		return
	}
	discovery, stop := context.WithTimeout(ctx, 5*time.Second)
	advertised, _ := s.node.Discover(discovery)
	stop()
	for _, p := range advertised {
		if len(ids) >= 128 {
			break
		}
		ids[p.ID.String()] = true
	}
	for id := range health {
		if !ids[id] {
			delete(health, id)
		}
	}
	peers := s.repairPeers(ctx, ids)
	if ctx.Err() != nil {
		return
	}
	for id, p := range peers {
		health[id] = policy.ObserveRepairHeartbeat(health[id], now, p.online)
	}
	var jobs []repairJob
	for _, lease := range leases {
		planned, err := planDelegatedRepair(lease, peers, health, now)
		if err != nil {
			s.log("Repair planning deferred: " + err.Error())
			continue
		}
		jobs = append(jobs, planned...)
	}
	sort.SliceStable(jobs, func(i, j int) bool {
		return jobs[i].action.Critical && !jobs[j].action.Critical
	})
	completed := 0
	for _, job := range jobs {
		if ctx.Err() != nil {
			break
		}
		if s.copyDelegatedReplica(ctx, job) {
			completed++
		}
	}
	if completed > 0 {
		s.log(fmt.Sprintf("Verified and committed %d encrypted replica repairs.", completed))
	}
}

func planDelegatedRepair(lease rewards.RepairLease, peers map[string]repairPeer, health map[string]policy.RepairObservation, now time.Time) ([]repairJob, error) {
	var shards []policy.RepairShard
	index := map[string]int{}
	content := map[string]rewards.Assignment{}
	for _, a := range lease.Assignments {
		i, known := index[a.Hash]
		if !known {
			i = len(shards)
			index[a.Hash] = i
			content[a.Hash] = a
			shards = append(shards, policy.RepairShard{Hash: a.Hash})
		}
		shards[i].Holders = append(shards[i].Holders, a.PeerID)
	}
	var candidateIDs []string
	for id, p := range peers {
		if p.free > 0 && p.wallet != "" && p.wallet != lease.Owner {
			candidateIDs = append(candidateIDs, id)
		}
	}
	sort.Strings(candidateIDs)
	var candidates []policy.RepairCandidate
	for _, id := range candidateIDs {
		if len(candidates) >= 128 {
			break
		}
		candidates = append(candidates, policy.RepairCandidate{ID: id, FreeSlots: peers[id].free})
	}
	plan, err := policy.PlanRepairs(shards, health, candidates, now)
	if err != nil {
		return nil, err
	}
	var jobs []repairJob
	for _, action := range plan.Actions {
		target := content[action.Hash]
		target.PeerID = action.Destination
		target.Address = peers[action.Destination].wallet
		target.Addresses = nil
		jobs = append(jobs, repairJob{lease.ID, action, target})
	}
	return jobs, nil
}

func (s *Service) copyDelegatedReplica(ctx context.Context, job repairJob) bool {
	data, err := s.node.ReadReplica(ctx, job.action.Source, job.action.Hash)
	if err != nil || uint32(len(data)) != job.target.Size || proof.MerkleRoot(data) != job.target.Root {
		return false
	}
	grant, err := s.engine.BeginRepair(job.lease, job.target, job.action.Replace)
	if err != nil {
		return false
	}
	verified := false
	if err := s.node.StoreRepair(ctx, job.target.PeerID, job.lease, data); err == nil {
		got, err := s.node.ReadReplica(ctx, job.target.PeerID, job.target.Hash)
		verified = err == nil && bytes.Equal(got, data)
	}
	if err := s.engine.FinishRepair(grant, verified); err != nil {
		s.log("Repair commit deferred: " + err.Error())
		return false
	}
	return verified
}
