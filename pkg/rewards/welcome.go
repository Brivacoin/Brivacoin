package rewards

// ClaimWelcome credits one grant per wallet in this genesis. The RPC verifies
// that the requesting peer controls the wallet. Repeated claims are idempotent.
func (e *Engine) ClaimWelcome(address string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.fatal != nil {
		return e.fatal
	}
	if e.cfg.Ledger.WelcomeClaimed(address) {
		return nil
	}
	block, err := e.cfg.Ledger.MakeWelcomeBlock(e.cfg.Ledger.NextWelcomeSlot(), address)
	if err != nil {
		return err
	}
	if err := block.Sign(e.cfg.Signer); err != nil {
		return err
	}
	now := e.cfg.Now()
	if e.cfg.LedgerPath != "" {
		return e.cfg.Ledger.ApplyBlockAndSave(block, now, e.cfg.LedgerPath)
	}
	return e.cfg.Ledger.ApplyBlock(block, now)
}
