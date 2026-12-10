package ledger

import (
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/policy"
)

func TestHourlyActivationRequiresNetworkStart(t *testing.T) {
	f := newFixture(t)
	f.cfg.ChainID, f.cfg.EconomyVersion, f.cfg.GenesisTime = policy.PublicBetaPrefix+"hourly-start", policy.HourlyDualVersion, 3600
	l, err := New(f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, err := l.MakeWelcomeBlock(0, f.host.Address())
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Sign(f.validator); err != nil {
		t.Fatal(err)
	}
	if err := l.ApplyBlock(b, time.Unix(3599, 0)); err == nil || l.Snapshot().Minted != 0 {
		t.Fatal("issued before genesis")
	}
	if err := l.ApplyBlock(b, time.Unix(3600, 0)); err != nil || l.Balance(f.host.Address()) != f.cfg.WelcomeGrant() {
		t.Fatal("welcome at genesis", err)
	}
}
