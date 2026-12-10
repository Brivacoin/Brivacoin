package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// RecallParcel removes the sender's encrypted copy before contacting the
// recipient. The queue contains only the signed payment and delivery contact.
func (s *Service) RecallParcel(id string) (string, error) {
	s.op.RLock()
	defer s.op.RUnlock()
	if err := s.assertRunning(); err != nil {
		return "", err
	}
	if !safeParcelID(id) {
		return "", errors.New("invalid delivery ID")
	}
	// Serialize only this envelope with its retry worker. A draft's ID
	// changes when it is signed. Never hold two hashed work locks at once.
	lock := s.parcelWork(id)
	lock.Lock()
	defer func() { lock.Unlock() }()
	if _, err := os.Stat(filepath.Join(s.outboxPath(), id+".queue")); err == nil {
		signed, e := s.paidDraftID(id)
		if e != nil {
			return "", e
		}
		if e = s.removeQueuedShadow(id); e != nil {
			return "", e
		}
		if signed == "" {
			return "Queued message cancelled", nil
		}
		id = signed
		lock.Unlock()
		lock = s.parcelWork(id)
		lock.Lock()
	} else if !os.IsNotExist(err) {
		return "", err
	}
	p, err := s.outboxRead(id)
	if err != nil {
		return "", err
	}
	if err := s.preserveDeliveryPayment(p.Tx); err != nil {
		return "", err
	}
	if err := s.removeQueuedShadow(p.Tx.ContractID); err != nil {
		return "", err
	}
	if p.Unsent && !p.RecallPending {
		if err := os.Remove(filepath.Join(s.outboxPath(), id+".enc")); err != nil {
			return "", err
		}
		return "Cancelled before delivery", nil
	}
	if !p.RecallPending {
		clear(p.Raw)
		p.Raw = nil
		p.RecallPending = true
		if err := s.outboxWrite(id, p); err != nil {
			return "", err
		}
	}
	return s.finishRecall(s.ctx, id, p)
}

const (
	recallMailboxCleared     = "Mailbox copies removed · awaiting recipient confirmation"
	recallRecipientConfirmed = "Recipient confirmed · mailbox cleanup pending"
)

func (p paidParcel) allMailboxesCleared() bool {
	for _, host := range p.Custodians {
		if !slices.Contains(p.RecallCleared, host) {
			return false
		}
	}
	return true
}

func (p paidParcel) recallStatus() string {
	if p.RecallAcknowledged {
		if p.allMailboxesCleared() {
			return "Recalled"
		}
		return recallRecipientConfirmed
	}
	if len(p.Custodians) > 0 && p.allMailboxesCleared() {
		return recallMailboxCleared
	}
	return "Recall pending"
}

// Called with exclusive access to this parcel. A relay reports only removal
// from its own mailbox. Only the recipient's verified signature can attest
// that its inbox tombstone was written. Preserve both across restarts.
func (s *Service) finishRecall(ctx context.Context, id string, p paidParcel) (string, error) {
	if !p.RecallPending {
		return "", errors.New("no pending recall")
	}
	if err := os.Remove(filepath.Join(s.outboxPath(), id+".enc")); err != nil && !os.IsNotExist(err) {
		return "", err
	}
	for _, host := range p.Custodians {
		if slices.Contains(p.RecallCleared, host) {
			continue
		}
		call, cancel := context.WithTimeout(ctx, 4*time.Second)
		err := s.rpc.RecallMailHost(call, host, id)
		cancel()
		if err == nil {
			p.RecallCleared = append(p.RecallCleared, host)
			if err = s.outboxWrite(id, p); err != nil {
				return "", err
			}
		}
	}
	if !p.RecallAcknowledged {
		call, cancel := context.WithTimeout(ctx, 4*time.Second)
		directErr := s.rpc.RecallParcel(call, p.Contact, p.Tx)
		cancel()
		if directErr == nil || s.rpc.RecalledMail(ctx, id, p.Contact, p.Custodians) {
			p.RecallAcknowledged = true
			if err := s.outboxWrite(id, p); err != nil {
				return "", err
			}
		}
	}
	if !p.RecallAcknowledged || !p.allMailboxesCleared() {
		return p.recallStatus(), nil
	}
	if err := os.Remove(filepath.Join(s.outboxPath(), id+".recall")); err != nil {
		return "", err
	}
	return "Recalled", nil
}

func (s *Service) resumeRecalls(ctx context.Context) {
	ticker := time.NewTicker(8 * time.Second)
	defer ticker.Stop()
	cursor := ""
	for ctx.Err() == nil {
		cursor = s.retryParcelRecall(ctx, cursor)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Retry one queued recipient per pass in stable order. An offline recipient
// must not delay the settlement loop or starve other recalls.
func (s *Service) retryParcelRecall(ctx context.Context, cursor string) string {
	entries, err := os.ReadDir(s.outboxPath())
	if err != nil {
		return cursor
	}
	var first, next string
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".recall")
		if !ok || !safeParcelID(id) {
			continue
		}
		if first == "" {
			first = id
		}
		if id > cursor {
			next = id
			break
		}
	}
	if next == "" {
		next = first
	}
	if next == "" || ctx.Err() != nil || !s.op.TryRLock() {
		return cursor
	}
	defer s.op.RUnlock()
	lock := s.parcelWork(next)
	if !lock.TryLock() {
		return next
	}
	defer lock.Unlock()
	p, err := s.outboxRead(next)
	if err == nil && p.RecallPending {
		_, err = s.finishRecall(ctx, next, p)
	}
	if err != nil && !os.IsNotExist(err) && ctx.Err() == nil {
		s.log("Pending recall needs local storage attention: " + err.Error())
	}
	return next
}
