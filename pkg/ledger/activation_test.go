package ledger

import (
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/policy"
)

func TestPublicActivationAndLegacyPublicFaucetReplay(t *testing.T) {
	for _, tc := range []struct {
		chain string
		grant Amount
	}{
		{policy.PublicBetaPrefix + "activation", AtomsPerIBR},
		{"ibr-lab-public-v1-activation", 10 * AtomsPerIBR},
	} {
		t.Run(tc.chain, func(t *testing.T) {
			f := newFixture(t)
			f.cfg.ChainID = tc.chain
			l, err := New(f.cfg)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Unix(f.cfg.GenesisTime, 0)
			file := filepath.Join(t.TempDir(), "ledger.json")
			address := f.host.Address()
			b, err := l.MakeWelcomeBlock(l.NextWelcomeSlot(), address)
			if err != nil {
				t.Fatal(err)
			}
			if err = b.Sign(f.validator); err != nil {
				t.Fatal(err)
			}
			if err = l.ApplyBlockAndSave(b, now, file); err != nil {
				t.Fatal(err)
			}
			saved, err := LoadAt(file, f.cfg, now)
			if err != nil {
				t.Fatal(err)
			}
			acct, totals := saved.WalletTotals(address)
			if acct.Balance != tc.grant || !acct.Welcomed || acct.Contributed || totals.Minted != tc.grant || totals.WelcomeIssued != tc.grant || saved.Snapshot().RewardedSlots != 0 {
				t.Fatalf("unexpected wallet or counters at genesis: %+v %+v", acct, totals)
			}
			if got := f.cfg.WelcomeRemaining(totals.WelcomeIssued); got != WelcomeBudget-tc.grant {
				t.Fatal("wrong remaining bonus", got)
			}
		})
	}
	legacy := Config{ChainID: "ibr-lab-public-v1-genesis-compat", ValidatorPublicKey: ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)}
	if got := GenesisID(legacy); got != "d13267d064d590c1179dd36523e4d58d6b7d3a13d881b5b60c26e5d4915d3170" {
		t.Fatalf("released public v1 genesis hash changed: %s", got)
	}
}

func TestConcurrentLastPublicActivationDoesNotExceedEitherPool(t *testing.T) {
	f := newFixture(t)
	f.cfg.ChainID = policy.PublicBetaPrefix + "last-grant"
	l, err := New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	l.state.WelcomeIssued = 99_999 * AtomsPerIBR
	l.state.Minted = MaxSupply - AtomsPerIBR
	l.state.Burned = 5 * AtomsPerIBR
	l.state.Circulating = l.state.Minted - l.state.Burned
	if f.cfg.WelcomeRemaining(l.Totals().WelcomeIssued) != AtomsPerIBR {
		t.Fatal("expected one grant remaining")
	}
	claim := func(address string) error {
		b, err := l.MakeWelcomeBlock(l.NextWelcomeSlot(), address)
		if err != nil {
			return err
		}
		if err = b.Sign(f.validator); err != nil {
			return err
		}
		return l.ApplyBlock(b, time.Unix(f.cfg.GenesisTime, 0))
	}
	results := make(chan error, 2)
	for _, address := range []string{f.host.Address(), f.other.Address()} {
		go func() { results <- claim(address) }()
	}
	first, second := <-results, <-results
	if (first == nil) == (second == nil) {
		t.Fatalf("one slot should admit exactly one grant: %v, %v", first, second)
	}
	if err = claim(f.bystander.Address()); err == nil {
		t.Fatal("a fresh claim exceeded the exhausted pool")
	}
	totals := l.Totals()
	if totals.Minted != MaxSupply || totals.WelcomeIssued != 100_000*AtomsPerIBR || f.cfg.WelcomeRemaining(totals.WelcomeIssued) != 0 || totals.Circulating != MaxSupply-totals.Burned {
		t.Fatalf("incorrect final monetary counters %+v", totals)
	}
}
