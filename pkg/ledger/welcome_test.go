package ledger

import (
	"path/filepath"
	"testing"
	"time"
)

func TestWelcomePerWalletReplayAndPersistence(t *testing.T) {
	f := newFixture(t)
	path := filepath.Join(t.TempDir(), "ledger.json")
	claim := func(address string) Block {
		b, err := f.ledger.MakeWelcomeBlock(f.ledger.NextWelcomeSlot(), address)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Sign(f.validator); err != nil {
			t.Fatal(err)
		}
		return b
	}
	now := time.Unix(1, 0)
	for _, address := range []string{f.host.Address(), f.other.Address()} {
		if err := f.ledger.ApplyBlockAndSave(claim(address), now, path); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.ledger.ApplyBlock(claim(f.host.Address()), now); err == nil {
		t.Fatal("duplicate wallet grant")
	}
	reloaded, err := LoadAt(path, f.cfg, now)
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.WelcomeClaimed(f.host.Address()) || reloaded.Balance(f.other.Address()) != WelcomeAmount || reloaded.Snapshot().WelcomeIssued != 2*WelcomeAmount || reloaded.Snapshot().RewardedSlots != 0 {
		t.Fatal("replayed grants changed the pool or a proof slot")
	}
	tx, err := NewTransfer(f.cfg, f.host, f.other.Address(), WelcomeAmount, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.ledger.ApplyBlock(f.block(t, 0, []Transaction{tx}, nil), time.Unix(SecondsPerSlot, 0)); err != nil {
		t.Fatal(err)
	}
	if !f.ledger.WelcomeClaimed(f.host.Address()) || f.ledger.Balance(f.host.Address()) != 0 {
		t.Fatal("spending erased the wallet's original claim")
	}
}

func TestWelcomeRejectsTamperedFutureAndExhausted(t *testing.T) {
	f := newFixture(t)
	f.fund(t)
	now := time.Unix(SecondsPerSlot, 0)
	b, err := f.ledger.MakeWelcomeBlock(1, f.host.Address())
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Sign(f.validator); err != nil {
		t.Fatal(err)
	}
	tampered := b
	tampered.WelcomeAddress = f.other.Address()
	if err = f.ledger.ApplyBlock(tampered, now); err == nil {
		t.Fatal("tampered grant accepted")
	}
	future, err := f.ledger.MakeWelcomeBlock(2, f.host.Address())
	if err != nil {
		t.Fatal(err)
	}
	if err = future.Sign(f.validator); err != nil {
		t.Fatal(err)
	}
	if err = f.ledger.ApplyBlock(future, now); err == nil {
		t.Fatal("future grant accepted")
	}
	f.ledger.state.WelcomeIssued = WelcomeBudget
	f.ledger.state.Minted = WelcomeBudget + HourlyEmission(0)
	if err = f.ledger.ApplyBlock(b, now); err == nil {
		t.Fatal("welcome budget exceeded")
	}
}
