package app

import (
	"fmt"
	"time"

	"brivacoin.local/ibr/pkg/launchproof"
	"brivacoin.local/ibr/pkg/ledger"
)

func (s *Service) launchStatus(line string) {
	s.mu.Lock()
	s.launchLine = line
	s.launchHours, s.launchPending = 0, ""
	s.mu.Unlock()
}

func (s *Service) publishProvisional(hours []uint64, status string) {
	var amount ledger.Amount
	for _, n := range hours {
		amount += ledger.HourlyEmission(n)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.launchLine = fmt.Sprintf("%s · %d provisional hours · %s IBR pending (not spendable)", status, len(hours), ledger.FormatAmount(amount))
	s.launchHours, s.launchPending = len(hours), ledger.FormatAmount(amount)
}

func launchWindow(start int64, now time.Time) (uint64, bool) {
	elapsed := now.Unix() - start
	if elapsed < 0 {
		return 0, false
	}
	n := uint64(elapsed / 3600)
	return n, n <= ledger.TerminalRewardSlots && elapsed%3600 < int64(launchproof.Window/time.Second)
}
