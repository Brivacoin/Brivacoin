package app

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDesktopUnlockPublishesOnlyAuthenticatedWallet(t *testing.T) {
	s := runningService(t)
	record, _ := addCatalogFixture(t, s)
	address := s.wallet.Address()
	password := "desktop-test-wallet-password"
	if err := s.wallet.Save(filepath.Join(s.dir, "wallet.enc"), password); err != nil {
		t.Fatal(err)
	}
	ledgerPath := filepath.Join(s.dir, "ledger.json")
	if err := s.ledger.Save(ledgerPath); err != nil {
		t.Fatal(err)
	}
	if err := s.saveConfig(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if st, err := s.UnlockDesktop("wrong-test-password"); err == nil || st.Starting || st.Address != "" {
		t.Fatal("unauthenticated local session")
	}
	wait := func() State {
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if st := s.State(); !st.Starting {
				return st
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("desktop startup did not finish")
		return State{}
	}
	original, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	bad := []byte("test-damaged-ledger")
	if err = os.WriteFile(ledgerPath, bad, 0600); err != nil {
		t.Fatal(err)
	}
	initial, err := s.UnlockDesktop(password)
	if err != nil || !initial.Starting || initial.Running || !initial.SyncPending || initial.Address != address || initial.Balance != "" {
		t.Fatalf("missing local-only state: %+v, %v", initial, err)
	}
	if st := wait(); st.Screen != "unlock" || st.StartupError == "" || st.Address != "" || st.Running {
		t.Fatal("failed ledger load did not return to locked screen")
	}
	if got, err := os.ReadFile(ledgerPath); err != nil || !bytes.Equal(got, bad) {
		t.Fatal("startup replaced an unreadable ledger")
	}
	if err = os.WriteFile(ledgerPath, original, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = s.UnlockDesktop(password); err != nil {
		t.Fatal(err)
	}
	st := wait()
	if !st.Running || st.Address != address || st.StartupError != "" || len(st.Files) != 1 || st.Files[0].ID != record.ID {
		t.Fatal("re-open lost identity or catalog")
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = s.UnlockDesktop(password); err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	if st := s.State(); st.Starting || st.Running || st.Address != "" || st.Screen != "unlock" {
		t.Fatal("close raced with background startup")
	}
}

// Simulate an active upload's lifecycle read lock. A backup must neither wait
// behind it nor cause foreground operations to queue behind an exclusive lock.
func TestDesktopUnlockConcurrentCatalogSnapshot(t *testing.T) {
	s := runningService(t)
	f, _ := addCatalogFixture(t, s)
	s.op.RLock()
	defer s.op.RUnlock()
	done := make(chan error, 1)
	go func() {
		backup, err := s.CatalogBackup()
		if err == nil {
			var files map[string]fileRecord
			files, err = decodeCatalog(backup, s.wallet)
			if err == nil && files[f.ID].Name != f.Name {
				err = os.ErrInvalid
			}
		}
		if err == nil && s.ImportCatalog("unused") == nil {
			err = os.ErrInvalid
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("catalog operation stalled during a transfer")
	}
}
