package app

import (
	"errors"
	"os"
	"path/filepath"
)

func (s *Service) DeleteInboxParcel(id string) error {
	s.op.RLock()
	defer s.op.RUnlock()
	if err := s.assertRunning(); err != nil {
		return err
	}
	return s.rpc.DeleteInboxParcel(id)
}

// Pending deliveries and recalls retain their durable retry data. Removing a
// delivered sender copy never sends a recall or changes the signed payment.
func (s *Service) DeleteOutboxParcel(id string) error {
	s.op.RLock()
	defer s.op.RUnlock()
	if err := s.assertRunning(); err != nil {
		return err
	}
	lock := s.parcelWork(id)
	lock.Lock()
	defer lock.Unlock()
	p, err := s.outboxRead(id)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !p.Delivered || p.RecallPending {
		return errors.New("delivery or recall is still pending")
	}
	if err := s.removeQueuedShadow(p.Tx.ContractID); err != nil {
		return err
	}
	return os.Remove(filepath.Join(s.outboxPath(), id+".enc"))
}
