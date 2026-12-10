package ledger

import (
	"encoding/hex"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

// Two honest replicas can store different valid certificate subsets for the
// same chain. Neither may rely on its own subset when checking a complaint.
func TestEquivocationEvidenceAcrossCertificates(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Unix(36000, 0)
	cfg := Config{ChainID: policy.PublicBetaPrefix + "community-open-sanction", EconomyVersion: policy.HourlyDualVersion}
	keys := []*wallet.Wallet{testWallet(t), testWallet(t), testWallet(t)}
	sort.Slice(keys, func(i, j int) bool { return keys[i].Address() < keys[j].Address() })
	for _, w := range keys {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, w.Address())
	}
	a, err := New(cfg)
	must(err)
	b, err := New(cfg)
	must(err)
	offender, honest, host := keys[0], keys[1], keys[2]
	const ballot = uint64(ballotStride + 1)
	certify := func(v Block, signers ...*wallet.Wallet) Block {
		t.Helper()
		out := cloneBlock(v)
		for _, signer := range signers {
			x, err := cfg.SignApproval(v, signer)
			must(err)
			out.Approvals = append(out.Approvals, x)
			x.Ballot = ballot
			x.Signature = signer.Sign(committeeMessage(GenesisID(cfg), v, ballot))
			out.Certificate = append(out.Certificate, x)
		}
		return out
	}
	var first Block
	for i, w := range keys {
		v, err := a.MakeWelcomeBlock(a.NextWelcomeSlot(), w.Address())
		must(err)
		if i == 0 {
			first = v
		}
		must(a.ApplyBlock(certify(v, offender, honest), now))
		must(b.ApplyBlock(certify(v, honest, host), now))
	}
	if a.Tip() != b.Tip() {
		t.Fatal("certificate subset changed tip")
	}

	// Only the offender's unambiguous paid storage can be attributed to it.
	// A shared ID, a different payer and a delivery commitment are protected.
	const size = 1 << 20
	price, err := a.StoragePriceForTerm(size, false)
	must(err)
	own, other, shared, delivery := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64), strings.Repeat("d", 64)
	pay := func(w *wallet.Wallet, nonce uint64, id string) Transaction {
		t.Helper()
		tx, err := NewStoragePaymentForTerm(cfg, w, price, nonce, id, []HostWeight{{host.Address(), size}}, size, false)
		must(err)
		return tx
	}
	mail, err := NewPrivateDelivery(cfg, offender, host.Address(), delivery, 128, 0, 3)
	must(err)
	docs, err := a.MakeBlock(1, []Transaction{pay(offender, 1, own), pay(honest, 1, other), pay(offender, 2, shared), pay(honest, 2, shared), mail}, nil)
	must(err)
	for _, l := range []*Ledger{a, b} {
		must(l.ApplyBlock(certify(docs, honest, host), now))
	}
	alternative := cloneBlock(first)
	alternative.WelcomeAddress = host.Address()
	enc := hex.EncodeToString
	sign := func(w *wallet.Wallet, v Block, n uint64) string {
		return enc(w.Sign(committeeMessage(GenesisID(cfg), v, n)))
	}
	p := Penalty{Height: first.Height, Member: 0, Key: enc(offender.PublicKey()), Ballot: ballot,
		Original: sign(offender, first, ballot), Hash: alternative.Hash(), Signature: sign(offender, alternative, ballot)}
	for name, alter := range map[string]func(*Penalty){
		"different ballot":    func(x *Penalty) { x.Signature = sign(offender, alternative, ballot+ballotStride) },
		"wrong member":        func(x *Penalty) { x.Member = 1 },
		"malformed signature": func(x *Penalty) { x.Signature = "00" },
		"malformed key":       func(x *Penalty) { x.Key = strings.Repeat("z", 64) },
		"forged first":        func(x *Penalty) { x.Original = sign(honest, first, ballot) },
		"forged second":       func(x *Penalty) { x.Signature = sign(honest, alternative, ballot) },
		"same value":          func(x *Penalty) { x.Hash = first.Hash(); x.Signature = x.Original },
		"wrong parent": func(x *Penalty) {
			v := alternative
			v.PreviousHash = docs.Hash()
			x.Hash = v.Hash()
			x.Signature = sign(offender, v, ballot)
		},
		"not a validator": func(x *Penalty) {
			outsider := testWallet(t)
			x.Key = enc(outsider.PublicKey())
			x.Original = sign(outsider, first, ballot)
			x.Signature = sign(outsider, alternative, ballot)
		},
	} {
		t.Run(name, func(t *testing.T) {
			q := p
			alter(&q)
			if _, err := a.MakePenaltyBlock(q); err == nil {
				t.Fatal("invalid complaint accepted")
			}
		})
	}
	v, err := a.MakePenaltyBlock(p)
	must(err)
	must(b.ValidateProposal(v, now))
	bad := cloneBlock(v)
	bad.Penalty.Ballot += ballotStride
	if bad.Hash() == v.Hash() || a.ApplyBlock(certify(bad, honest, host), now) == nil {
		t.Fatal("tampered evidence accepted")
	}
	if a.ApplyBlock(certify(v, honest), now) == nil || a.Banned(offender.Address()) || len(a.SanctionedContracts()) != 0 {
		t.Fatal("complaint took effect without quorum")
	}
	before := a.Snapshot()
	for _, l := range []*Ledger{a, b} {
		must(l.ApplyBlock(certify(v, honest, host), now))
		if !l.Banned(offender.Address()) || l.Banned(honest.Address()) || l.Banned(host.Address()) {
			t.Fatal("wrong sanction target")
		}
		if _, ok := l.Config().CommitteeIndex(offender.PublicKey()); ok || l.Config().Quorum() != 2 {
			t.Fatal("disqualified signer retained voting authority or lowered quorum")
		}
		if _, err := l.MakePenaltyBlock(p); err == nil {
			t.Fatal("accepted repeated complaint")
		}
		ids := l.SanctionedContracts()
		if len(ids) != 1 || ids[own] != offender.Address() {
			t.Fatalf("unsafe contract attribution: %v", ids)
		}
	}
	if a.Tip() != b.Tip() || a.Snapshot().LastSlot != before.LastSlot || a.Snapshot().Minted != before.Minted {
		t.Fatal("divergence or changed reward accounting")
	}
	move := func(w *wallet.Wallet) Block {
		t.Helper()
		tx, err := NewTransfer(cfg, w, host.Address(), 1, a.Nonce(w.Address())+1)
		must(err)
		block, err := a.MakeBlock(2, []Transaction{tx}, nil)
		must(err)
		return block
	}
	if a.ValidateProposal(move(offender), now) == nil {
		t.Fatal("suspended sender allowed")
	}
	next := move(honest)
	if a.ApplyBlock(certify(next, offender, honest), now) == nil {
		t.Fatal("suspended validator retained vote")
	}
	must(a.ApplyBlock(certify(next, honest, host), now))
	must(b.ApplyBlock(certify(next, honest, host), now))
	path := filepath.Join(t.TempDir(), "chain.json")
	must(b.Save(path))
	replayed, err := LoadAt(path, cfg, now)
	must(err)
	if replayed.Tip() != a.Tip() || !replayed.Banned(offender.Address()) || replayed.Banned(honest.Address()) || replayed.Nonce(honest.Address()) != 3 {
		t.Fatal("replay lost sanction or honest transfer")
	}
}
