package chainnet

import (
	"context"
	"sort"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/wallet"
	"github.com/libp2p/go-libp2p/core/network"
)

func TestCommitteeCatchUpPagesWithStalledMirror(t *testing.T) {
	cfg := ledger.Config{ChainID: "ibr-test-committee-catchup", GenesisTime: time.Now().UTC().Truncate(time.Hour).Add(-48 * time.Hour).Unix()}
	signers := []*wallet.Wallet{freshWallet(t), freshWallet(t), freshWallet(t)}
	for _, w := range signers {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	sort.Strings(cfg.CommitteeAddresses)
	open := func(bootstrap []string) *Service {
		user := freshWallet(t)
		n := rpcNode(t, user, bootstrap)
		l, err := ledger.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(n, user, l, nil, "")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		return s
	}
	server := open(nil)
	var voters []*ledger.Voter
	for _, w := range signers[:2] {
		v, err := ledger.OpenVoter(t.TempDir(), server.Ledger, w)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = v.Close() })
		voters = append(voters, v)
	}
	for i := 0; i < 2*maxPageBlocks+3; i++ {
		b, err := server.Ledger.MakeWelcomeBlock(server.Ledger.NextWelcomeSlot(), freshWallet(t).Address())
		if err != nil {
			t.Fatal(err)
		}
		ballot, err := voters[0].NextBallot(voters[0].Promised())
		if err != nil {
			t.Fatal(err)
		}
		var promises []ledger.Promise
		for _, v := range voters {
			p, _, err := v.Prepare(b.Height, b.PreviousHash, ballot)
			if err != nil {
				t.Fatal(err)
			}
			promises = append(promises, p)
		}
		certified := b
		for _, v := range voters {
			a, err := v.Accept(b, time.Now(), ballot, promises)
			if err != nil {
				t.Fatal(err)
			}
			certified.Certificate = append(certified.Certificate, a)
		}
		if err = server.applyCertificate(certified); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(server.committeePage(1).Blocks); n != maxPageBlocks {
		t.Fatalf("unexpected page size %d", n)
	}
	stalled := open(nil)
	hold := make(chan struct{})
	defer close(hold)
	stalled.Node.Host().SetStreamHandler(stalled.protocol, func(stream network.Stream) { defer stream.Close(); <-hold })
	client := open([]string{stalled.Node.Addresses()[0], server.Node.Addresses()[0]})
	ctx, stop := context.WithTimeout(context.Background(), 6*time.Second)
	defer stop()
	n, err := client.Sync(ctx, "")
	if err != nil || n != 2*maxPageBlocks+3 || client.Ledger.Tip() != server.Ledger.Tip() {
		t.Fatalf("rejoined with %d blocks, err=%v", n, err)
	}
	if n, err = client.Sync(ctx, ""); err != nil || n != 0 {
		t.Fatalf("healthy mirror blocked by unresponsive peer: %d %v", n, err)
	}
}
