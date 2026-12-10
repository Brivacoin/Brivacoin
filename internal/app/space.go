package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/storage"
)

const decimalGB int64 = 1_000_000_000

func allocationFloorGB(c *NetworkConfig) int {
	if c != nil && c.Ledger.PairNetwork() {
		return 10
	}
	return 5
}

func maximumGB(dir string, reserved int64) int64 {
	limit, err := storage.AllocationLimit(dir, reserved)
	if err != nil {
		return 0
	}
	return limit / decimalGB
}

func writeNodeConfig(dir string, cfg localConfig) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return localfs.AtomicWrite(filepath.Join(dir, "node.json"), data)
}

func (s *Service) ResizeAllocation(gb int) (State, error) {
	s.op.Lock()
	defer s.op.Unlock()
	if floor := allocationFloorGB(s.fixedNetwork); gb < floor || gb > 16_000 {
		return State{}, fmt.Errorf("enter a whole number between %d and 16,000 GB", floor)
	}
	s.mu.Lock()
	vault, ctx := s.vault, s.ctx
	s.mu.Unlock()
	if vault == nil || ctx == nil {
		return State{}, errors.New("unlock the wallet to adjust storage")
	}
	capacity := int64(gb) * decimalGB
	if err := vault.Resize(ctx, capacity); err != nil {
		return State{}, err
	}
	s.mu.Lock()
	s.cfg.Allocation = capacity
	s.mu.Unlock()
	if err := s.saveConfig(); err != nil {
		return State{}, fmt.Errorf("vault resized, but saving the allocation setting failed: %w", err)
	}
	return s.State(), nil
}
