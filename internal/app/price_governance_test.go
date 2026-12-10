package app

import (
	"context"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
)

func TestIdleBetaSignerConfirmsVoteDates(t *testing.T) {
	s := runningServiceForChain(t, "ibr-lab-public-v1-idle-calendar")
	initial, err := s.GetPriceGovernance()
	if err != nil {
		t.Fatal(err)
	}
	opens, err := time.Parse(time.RFC3339, initial.WindowOpensAt)
	if err != nil {
		t.Fatal(err)
	}
	closes, err := time.Parse(time.RFC3339, initial.WindowClosesAt)
	if err != nil {
		t.Fatal(err)
	}
	for _, point := range []struct {
		at time.Time
		height uint64
		status string
	}{
		{opens.Add(-time.Second), 0, "Locked"},
		{opens, 1, "Open"},
		{opens, 1, "Open"},
		{opens.Add(time.Hour), 1, "Open"},
		{closes.Add(-time.Second), 1, "Open"},
		{closes, 2, "Locked"},
		{closes.Add(time.Hour), 2, "Locked"},
	} {
		s.tickSigner(context.Background(), point.at)
		view, err := s.GetPriceGovernance()
		if err != nil || s.ledger.Height() != point.height || view.Status != point.status {
			t.Fatalf("at %s: height %d, view %+v, err %v", point.at, s.ledger.Height(), view, err)
		}
	}
	final, err := s.GetPriceGovernance()
	if err != nil || final.Result != "Quorum not reached" || final.PreviousVoters != 0 || final.CurrentPrice != initial.CurrentPrice {
		t.Fatalf("empty vote changed rate: %+v %v", final, err)
	}
}

// These five service instances run over real loopback libp2p connections. A
// historical test genesis lets the normal RPC timestamp check accept every
// block. Production VoteStoragePrice, mempool admission and sync are unchanged.
func TestFiveWalletsVoteThroughDesktopService(t *testing.T) {
	signer := runningServiceForChainAt(t, "ibr-lab-public-v1-service-votes", time.Date(2010, 1, 1, 0, 0, 0, 0, time.UTC))
	participants := []*Service{signer}
	for len(participants) < 5 {
		participants = append(participants, followerService(t, signer))
	}
	discoverAppHosts(t, signer, participants[1:])
	network := signer.cfg.Network.Ledger
	view, err := signer.GetPriceGovernance()
	if err != nil {
		t.Fatal(err)
	}
	first := view.WindowStartSlot
	at := func(slot uint64) time.Time {
		return time.Unix(network.GenesisTime+int64(slot+1)*network.SlotSeconds(), 0)
	}
	if _, err := participants[1].VoteStoragePrice("0.60", first); err == nil {
		t.Fatal("desktop accepted a vote before opening")
	}
	var proofHistory []ledger.HostWeight
	for i, participant := range participants {
		size := uint64(1024)
		if i < 2 {
			size = 4096
		}
		proofHistory = append(proofHistory, ledger.HostWeight{Address: participant.wallet.Address(), Bytes: size})
	}
	for slot := first - 24; slot < first; slot++ {
		block, err := signer.ledger.MakeBlock(slot, nil, proofHistory)
		if err != nil {
			t.Fatal(err)
		}
		if err = block.Sign(signer.wallet); err != nil {
			t.Fatal(err)
		}
		if err = signer.ledger.ApplyBlock(block, at(slot)); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	signer.tickSigner(ctx, at(first))
	for i, participant := range participants {
		bid := "0.45"
		if i < 2 {
			bid = "0.60"
		}
		if _, err := participant.VoteStoragePrice(bid, first); err != nil {
			t.Fatalf("wallet %d: %v", i, err)
		}
	}
	signer.tickSigner(ctx, at(first+1))
	open, err := signer.GetPriceGovernance()
	if err != nil || open.Voters != 5 || open.ProposedPrice != "0.60000000" || open.CurrentPrice != "0.50000000" {
		t.Fatalf("confirmed five service ballots: %+v %v", open, err)
	}
	if _, err := participants[1].VoteStoragePrice("0.55", first); err == nil {
		t.Fatal("desktop accepted a confirmed wallet's second vote")
	}
	signer.tickSigner(ctx, at(open.WindowEndSlot))
	for i, participant := range participants {
		if _, err := participant.rpc.Sync(ctx, signer.node.ID()); err != nil {
			t.Fatalf("wallet %d sync: %v", i, err)
		}
		last, err := participant.GetPriceGovernance()
		if err != nil || last.Result != "Approved" || last.PreviousVoters != 5 || last.CurrentPrice != "0.60000000" {
			t.Fatalf("wallet %d result: %+v, %v", i, last, err)
		}
	}
}
