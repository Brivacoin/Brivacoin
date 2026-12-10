package rewards

import (
	"encoding/hex"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/ledger"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

func TestRotatingCustodyHandoff(t *testing.T) {
	for _, ban := range []bool{false, true} {
		t.Run(map[bool]string{true: "double_vote", false: "owner_revocation"}[ban], func(t *testing.T) {
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			f := newRewardFixture(t)
			founders := []*wallet.Wallet{randomWallet(t), randomWallet(t), randomWallet(t)}
			sort.Slice(founders, func(i, j int) bool { return founders[i].Address() < founders[j].Address() })
			cfg := ledger.Config{ChainID: policy.PublicBetaPrefix + "community-open-custody", EconomyVersion: policy.HourlyDualVersion}
			for _, w := range founders {
				cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
			}
			now := time.Unix(3600, 0)
			l, err := ledger.New(cfg)
			must(err)
			owner := founders[0]
			var floor uint64
			openVoters := func(chain *ledger.Ledger) []*ledger.Voter {
				var voters []*ledger.Voter
				for _, w := range founders[:2] {
					v, err := ledger.OpenVoter(t.TempDir(), chain, w)
					must(err)
					t.Cleanup(func() { v.Close() })
					voters = append(voters, v)
				}
				return voters
			}
			voters := openVoters(l)
			certify := func(voters []*ledger.Voter, b ledger.Block) ledger.Block {
				t.Helper()
				ballot, err := voters[0].NextBallot(floor)
				must(err)
				floor = ballot
				var approvals, cert []ledger.Attestation
				var promises []ledger.Promise
				for i, v := range voters {
					p, _, err := v.Prepare(b.Height, b.PreviousHash, ballot)
					must(err)
					promises = append(promises, p)
					a, err := cfg.SignApproval(b, founders[i])
					must(err)
					approvals = append(approvals, a)
				}
				b.Approvals = approvals
				for _, v := range voters {
					a, err := v.Accept(b, now, ballot, promises)
					must(err)
					cert = append(cert, a)
				}
				b.Certificate = cert
				return b
			}
			b, err := l.MakeWelcomeBlock(0, owner.Address())
			must(err)
			welcome := certify(voters, b)
			must(l.ApplyBlock(welcome, now))
			start := func(signer *wallet.Wallet) *Engine {
				e, err := New(Config{Ledger: l, Signer: signer, Verifier: f.fake, StatePath: filepath.Join(t.TempDir(), "voter.enc"), Now: func() time.Time { return now }})
				must(err)
				return e
			}
			s, standby := start(founders[1]), start(randomWallet(t))
			if standby.activeSigner() || s.CustodyDigest() == "" || s.CustodyDigest() != standby.CustodyDigest() {
				t.Fatal("incorrect standby role or empty starting digest")
			}
			lease := f.lease(t, owner, 20, f.hosts[:1])
			lease.ChainID, lease.GenesisID = "", ""
			lease.EndSlot = cfg.LeaseEndForTerm(0, false)
			lease.SpreadRoute = "tor"
			must(lease.Sign(cfg, owner))
			price, err := l.StoragePriceForTerm(lease.LogicalBytes, false)
			must(err)
			tx, err := ledger.NewStoragePaymentForTerm(cfg, owner, price, 1, lease.ID, lease.Weights(), lease.LogicalBytes, false)
			must(err)
			if standby.Register(lease, tx) == nil {
				t.Fatal("standby admitted storage")
			}
			must(s.Register(lease, tx))
			if len(s.LeaseHeads("")) != 0 || s.CustodyDigest() != standby.CustodyDigest() {
				t.Fatal("pending data escaped to standby")
			}
			b, err = l.MakeBlock(0, []ledger.Transaction{tx}, nil)
			must(err)
			must(l.ApplyBlock(certify(voters, b), now))
			if standby.CustodyDigest() != "" {
				t.Fatal("incomplete standby signalled ready")
			}
			head := s.LeaseHeads("")[0]
			ev, ok := s.LeaseEvidence(lease.ID)
			if !ok || ev.Pending != nil || !standby.NeedsLease(head) {
				t.Fatal("missing paid record")
			}
			if standby.RecoverConfirmedLease(lease.ID, ev) == nil {
				t.Fatal("single-source recovery in open network")
			}
			forged, _ := s.LeaseEvidence(lease.ID)
			forged.Initial.Signature[0] ^= 1
			if standby.RecoverCertifiedCustody(custodyHead(lease.ID, forged), forged) == nil {
				t.Fatal("bad owner signature imported")
			}
			must(standby.RecoverCertifiedCustody(head, ev))
			if standby.CustodyDigest() != s.CustodyDigest() || len(standby.proofWork(now)) != 0 {
				t.Fatal("custody or voting role changed")
			}
			a := lease.Assignments[0]
			dst := f.hosts[1]
			must(s.AuthorizeSpread(dst.peer, dst.wallet.Address(), lease.ID, 1, a.Hash, a.Size))
			h2 := s.LeaseHeads("")[0]
			if h2.Revision != head.Revision || !standby.NeedsLease(h2) {
				t.Fatal("copy grant at same revision ignored")
			}
			ev, _ = s.LeaseEvidence(lease.ID)
			forged, _ = s.LeaseEvidence(lease.ID)
			forged.SpreadSeats[0].Host = f.hosts[2].peer
			if standby.RecoverCertifiedCustody(h2, forged) == nil || standby.RecoverCertifiedCustody(custodyHead(lease.ID, forged), forged) == nil {
				t.Fatal("forged copy grant accepted")
			}
			must(standby.RecoverCertifiedCustody(h2, ev))
			standby, err = New(standby.cfg)
			must(err)
			if standby.CustodyDigest() != s.CustodyDigest() || standby.NeedsLease(h2) {
				t.Fatal("copy history lost on restart")
			}
			if ban {
				fork, err := ledger.New(cfg)
				must(err)
				other, err := fork.MakeWelcomeBlock(0, randomWallet(t).Address())
				must(err)
				prior := floor
				floor = 0
				conflict := certify(openVoters(fork), other)
				floor = prior
				if conflict.Certificate[0].Ballot != welcome.Certificate[0].Ballot {
					t.Fatal("unequal ballots in test setup")
				}
				first := welcome.Certificate[0]
				pen := ledger.Penalty{Key: hex.EncodeToString(first.PublicKey), Original: hex.EncodeToString(first.Signature), Ballot: first.Ballot, Height: welcome.Height, Member: welcome.Certificate[0].Member, Hash: conflict.Hash(), Signature: hex.EncodeToString(conflict.Certificate[0].Signature)}
				p, err := l.MakePenaltyBlock(pen)
				must(err)
				must(l.ApplyBlock(certify(voters, p), now))
				if !l.Banned(owner.Address()) {
					t.Fatal("sanction missing")
				}
				must(s.ApplySanctions())
				if len(s.SpreadOffers(f.hosts[2].peer, f.hosts[2].wallet.Address())) != 0 || s.AuthorizeUpload(owner.Address(), a.PeerID, lease.ID, a.Hash, a.Size) == nil {
					t.Fatal("banned upload still live")
				}
			} else {
				_, err = s.RevokeWithEvidence(owner.Address(), lease, SignLeaseRevocation(cfg, lease.ID, owner))
				must(err)
			}
			h3 := s.LeaseHeads("")[0]
			ev, _ = s.LeaseEvidence(lease.ID)
			if !h3.Retired || !h3.Revoked || ev.Retired.Evidence == nil {
				t.Fatal("lost archived lease")
			}
			forged, _ = s.LeaseEvidence(lease.ID)
			forged.Retired.Locations = append(forged.Retired.Locations, Assignment{PeerID: dst.peer, Hash: lease.ID})
			if standby.RecoverCertifiedCustody(custodyHead(lease.ID, forged), forged) == nil {
				t.Fatal("forged purge grant accepted")
			}
			must(standby.RecoverCertifiedCustody(h3, ev))
			standby, err = New(standby.cfg)
			must(err)
			if standby.CustodyDigest() != s.CustodyDigest() || standby.NeedsLease(h2) {
				t.Fatal("revocation lost or resurrected")
			}
			if !standby.AllowPurge(owner.Address(), lease.ID, a.Hash, dst.peer) || standby.AllowPurge(owner.Address(), lease.ID, lease.ID, dst.peer) || standby.AllowPurge(dst.wallet.Address(), lease.ID, a.Hash, dst.peer) {
				t.Fatal("cleanup not restricted to owner and committed ciphertext")
			}
		})
	}
}
