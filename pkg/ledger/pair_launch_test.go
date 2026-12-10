package ledger

import (
	"strings"
	"testing"
	"time"

	"brivacoin.local/ibr/pkg/launchproof"
)

func TestPairLaunchDomainAndLockedBootstrap(t *testing.T) {
	cfg, keys := pairRewardsFixture(t)
	cfg.GenesisTime = 36000
	cfg.ChainID = pairLaunchPrefix + "f0-" + strings.Repeat("d", 24)
	private, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.FounderOnly() || cfg.LaunchOperator() != keys[0].Address() {
		t.Fatal("private signer lost")
	}
	now := time.Unix(cfg.GenesisTime+3610, 0)
	if _, err := private.MakeLaunchBlock(launchproof.Page{}, now); err == nil {
		t.Fatal("private profile opened settlement")
	}
	b, err := private.MakeWelcomeBlock(0, keys[0].Address())
	if err != nil {
		t.Fatal(err)
	}
	if private.ValidateProposal(b, now) == nil || private.Height() != 0 {
		t.Fatal("premature grant")
	}
	final := cfg
	final.ChainID = pairLaunchPrefix + "s0-" + strings.Repeat("a", 24)
	if final.FounderOnly() || final.LaunchOperator() != keys[0].Address() || GenesisID(final) == GenesisID(cfg) || LaunchJournalID(final) != LaunchJournalID(cfg) {
		t.Fatal("bootstrap/final domain mismatch")
	}
	l, err := New(final)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.MakeLaunchBlock(launchproof.Page{}, now); err != nil {
		t.Fatal(err)
	}
	changed := final
	changed.GenesisTime += 3600
	if LaunchJournalID(changed) == LaunchJournalID(cfg) {
		t.Fatal("changed UTC accepted")
	}
	changed = final
	changed.ChainID = pairLaunchPrefix + "s1-" + strings.Repeat("a", 24)
	if LaunchJournalID(changed) == LaunchJournalID(cfg) || changed.LaunchOperator() != keys[1].Address() {
		t.Fatal("changed signer accepted")
	}
	changed.CommitteeAddresses = []string{keys[1].Address(), keys[0].Address()}
	if LaunchJournalID(changed) != LaunchJournalID(cfg) {
		t.Fatal("index change invalidated same founder")
	}
	for _, id := range []string{"s0-", "sf-" + strings.Repeat("0", 24), "f2-" + strings.Repeat("a", 24), "s1-" + strings.Repeat("X", 24), "f1-" + strings.Repeat("a", 25)} {
		changed.ChainID = pairLaunchPrefix + id
		if changed.LaunchOperator() != "" || changed.FounderOnly() {
			t.Fatal("malformed launch domain recognized")
		}
	}
}
