package ledger

import (
	"sort"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/wallet"
)

func TestStarterConstraintsAndJournalReplay(t *testing.T) {
	seats := []*wallet.Wallet{testWallet(t), testWallet(t), testWallet(t)}
	cfg := Config{ChainID: policy.PublicBetaPrefix + "journal", TestStarter: seats[0].Address(), EconomyVersion: DualEconomyVersion}
	for _, s := range seats {
		cfg.CommitteeAddresses = append(cfg.CommitteeAddresses, s.Address())
	}
	sort.Strings(cfg.CommitteeAddresses)
	for _, invalid := range []Config{
		{ChainID: "ibr-dev-other", CommitteeAddresses: cfg.CommitteeAddresses, TestStarter: cfg.TestStarter},
		{ChainID: cfg.ChainID, CommitteeAddresses: cfg.CommitteeAddresses, TestStarter: testWallet(t).Address()},
		{ChainID: cfg.ChainID, ValidatorPublicKey: seats[0].PublicKey(), TestStarter: cfg.TestStarter},
	} {
		if _, err := New(invalid); err == nil {
			t.Fatal("accepted starter outside its test scope")
		}
	}
	old := cfg
	old.TestStarter = ""
	if GenesisID(old) == GenesisID(cfg) {
		t.Fatal("starter missing from genesis commitment")
	}
	l, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	v, err := OpenVoter(dir, l, seats[0])
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(500, 0)
	a, b := testWallet(t), testWallet(t)
	first, err := l.MakeWelcomeBlock(0, a.Address())
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := v.AttestStarter(first, now)
	if err != nil {
		t.Fatal(err)
	}
	if err = v.Close(); err != nil {
		t.Fatal(err)
	}
	v, err = OpenVoter(dir, l, seats[0])
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	replacement, err := l.MakeWelcomeBlock(0, b.Address())
	if err != nil {
		t.Fatal(err)
	}
	recovered, err := v.AttestStarter(replacement, now)
	if err != nil || recovered.Hash() != accepted.Hash() {
		t.Fatal("lost promised activation after crash", err)
	}
	if err = l.ApplyBlock(recovered, now); err != nil {
		t.Fatal(err)
	}
	if _, err = v.AttestStarter(replacement, now); err == nil {
		t.Fatal("accepted stale replacement")
	}
	grant, err := l.MakeWelcomeBlock(0, b.Address())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v.AttestStarter(grant, now); err == nil {
		t.Fatal("issued second welcome alone")
	}
	tx, err := NewTransfer(cfg, a, b.Address(), 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	payment, err := l.MakeBlock(0, []Transaction{tx}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = v.AttestStarter(payment, now); err == nil {
		t.Fatal("starter alone authorized a payment")
	}
	for _, host := range []HostWeight{{b.Address(), 5_000_000_000}, {a.Address(), 4_000_000_000}, {a.Address(), 16_001_000_000_000}, {a.Address(), 5_000_000_001}} {
		proof, err := l.MakeBlock(0, nil, []HostWeight{host})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = v.AttestStarter(proof, now); err == nil {
			t.Fatal("invalid self-reported test capacity")
		}
	}
	if !l.StarterOpen() || l.Height() != 1 || l.Balance(a.Address()) != WelcomeAmount {
		t.Fatal("failed proposal changed opening state")
	}
}
