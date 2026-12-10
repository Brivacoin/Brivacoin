package app

import (
	"brivacoin.local/ibr/pkg/ledger"
	"context"
	"slices"
	"time"
)

// Signing rights require confirmed membership on the local verified chain.
func (s *Service) setValidatorState(st *State, c ledger.Config) {
	st.Rotating = true
	st.ValidatorCount, st.ValidatorQuorum = c.CommitteeSize(), c.Quorum()
	st.CommunityIndependent = true
	for _, a := range c.ActiveAddresses() {
		if slices.Contains(c.CommitteeAddresses, a) {
			st.CommunityIndependent = false
			break
		}
	}
	signer := s.wallet
	st.IsValidator = s.rpc != nil && s.rpc.ActiveValidator()
	st.ValidatorRounds, st.ValidatorSpan, st.ValidatorRecent = s.ledger.ValidatorProgress(signer.Address())
	switch {
	case s.ledger.Banned(signer.Address()):
		st.ValidatorStatus = "banned"
	case st.IsValidator:
		st.ValidatorStatus = "active"
	case s.ledger.EligibleValidator(signer.Address()):
		st.ValidatorStatus = "eligible"
	default:
		st.ValidatorStatus = "verifying"
	}
}

func (s *Service) watchOutage(ctx context.Context) {
	runPeriodic(ctx, 30*time.Second, func() {
		attempt, stop := context.WithTimeout(ctx, 25*time.Second)
		defer stop()
		if err := s.rpc.RecoverValidators(attempt); err != nil && ctx.Err() == nil {
			s.log("Validator recovery pending: " + err.Error())
		}
	})
}

func (s *Service) maintainCommittee(ctx context.Context) {
	if s.ledger.Config().PairNetwork() {
		done := make(chan struct{})
		go func() { defer close(done); s.watchOutage(ctx) }()
		defer func() { <-done }()
	}

	runPeriodic(ctx, 5*time.Second, func() {
		if s.node.Peers() == 0 || !s.rpc.ActiveValidator() || !s.ledger.RotationReady() {
			return
		}
		attempt, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		_ = s.rpc.RotateValidators(attempt)
	})
}

func (s *Service) maintainSanctions(ctx context.Context) {
	runPeriodic(ctx, 15*time.Second, func() {
		if s.node.Peers() == 0 {
			return
		}
		attempt, cancel := context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
		_ = s.rpc.SettlePenalties(attempt)
		if s.engine != nil {
			_ = s.engine.ApplySanctions()
		}
		_ = s.rpc.PurgePenalizedUploads(attempt, s.vault)
	})
}
