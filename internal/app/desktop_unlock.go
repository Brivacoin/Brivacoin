package app

// UnlockDesktop authenticates locally before showing anything about the
// wallet. The desktop can read this snapshot while the ledger is replayed,
// the vault opened and the network started. No balance or signing key enters
// the snapshot before verification. The ordinary synchronous Unlock remains
// available to callers that require a fully constructed node on return.
func (s *Service) UnlockDesktop(password string) (State, error) {
	s.op.Lock()
	w, cfg, err := s.openWallet(password)
	if err != nil {
		s.op.Unlock()
		return State{}, err
	}
	profile := cfg.Network.Ledger
	state := State{
		Rotating: profile.Rotating(), HourlyPayouts: profile.HourlyPayouts(), Screen: "dashboard", Starting: true, SyncPending: true, Status: "Checking local ledger",
		Address: w.Address(), ChainID: profile.ChainID, GenesisID: cfg.Network.GenesisID,
		PublicTestnet: s.publicTestnet, Lab: profile.IsLab(), Capacity: cfg.Allocation,
		AutomaticWelcome: profile.AutomaticWelcome(), StorageChoice: profile.StorageChoice(),
		OneTimeStorage: profile.OneTimeStorage(),
	}
	s.mu.Lock()
	s.startupError = ""
	snapshot := state
	s.starting = &snapshot
	s.mu.Unlock()
	// Keep exclusive lifecycle ownership until startup has succeeded or all
	// acquired resources have been released. Close waits for this same lock.
	// State reads need only mu, so they never wait for the network.
	go func() {
		defer s.op.Unlock()
		_, err := s.finishUnlock(w, cfg)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.starting = nil
		if err != nil {
			s.startupError = "Could not start the node. " + err.Error()
		}
	}()
	return state, nil
}
