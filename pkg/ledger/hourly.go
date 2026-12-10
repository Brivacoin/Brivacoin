package ledger

import "brivacoin.local/ibr/pkg/policy"

func (c Config) HourlyPayouts() bool { return c.EconomyVersion == policy.HourlyDualVersion }

// Only the verified block sequence contributes shares. Accrual is replayed
// from those blocks, never supplied by a local timer, server or wallet.
func (s *State) closeHour(completed uint64, payouts map[string]Amount) error {
	if completed <= s.LastPaidHour {
		return nil
	}
	for address, a := range s.Accounts {
		if a.Accrued == 0 {
			continue
		}
		n := a.Accrued
		a.Accrued = 0
		s.Accounts[address] = a
		minted, err := addAmount(s.Minted, n)
		if err != nil {
			return err
		}
		if err = creditPayout(s, address, n, payouts); err != nil {
			return err
		}
		s.Minted = minted
	}
	s.LastPaidHour = completed
	return nil
}

// HourlyCloseDue is evaluated only after the final proof slot of the hour
// has passed. A transaction-only block on slot 359 must leave that proof
// eligible. If the last host went offline, a certified empty block at slot
// 360 or later releases only previous accrual, with no new host credits.
func (l *Ledger) HourlyCloseDue(slot uint64) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if !l.cfg.HourlyPayouts() || slot/policy.PublicBetaSlotsPerHour <= l.state.LastPaidHour {
		return false
	}
	for _, a := range l.state.Accounts {
		if a.Accrued != 0 {
			return true
		}
	}
	return false
}
