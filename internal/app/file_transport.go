package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/filecrypto"
	"brivacoin.local/ibr/pkg/p2p"
	"brivacoin.local/ibr/pkg/policy"
	"brivacoin.local/ibr/pkg/rewards"
)

// The preference belongs to this installation, never to a transferred catalog.
// Keep it separate from the signed mesh profile and from the wallet.
type fileRoute struct {
	staging stageBudget
	history hostPerformance
	edit    sync.Mutex
	mode    atomic.Value // string, process-local until explicitly saved for this genesis
}

const fileRouteName = "file-transport-v1"
const relayPaused = "File route paused. Select Relay only or Auto on this computer and the original hosts to resume."

func (r *fileRoute) current() string {
	mode, _ := r.mode.Load().(string)
	if mode == "" {
		return "tor"
	}
	return mode
}
func validFileMode(mode string) bool {
	switch mode {
	case "relay", "auto", "tor":
		return true
	}
	return false
}
func permitsRelay(mode string) bool { return mode == "auto" || mode == "relay" }

// Only a previously saved route may use a retired value. Never advertise
// addresses or open a new listener when resuming a pre-0.7.4 transfer.
func privateFileRoute(mode string) string {
	switch mode {
	case "auto-direct", "auto":
		return "auto"
	case "relay":
		return "relay"
	default:
		return "tor"
	}
}

func (s *Service) GetFileTransport() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.node == nil || !s.publicTestnet {
		return "unsupported"
	}
	return s.fileRoute.current()
}

func (s *Service) loadFileTransport() {
	s.fileRoute.mode.Store("tor")
	if !s.publicTestnet {
		return
	}
	raw, e := localfs.Read(filepath.Join(s.dir, fileRouteName), 256)
	if os.IsNotExist(e) {
		return
	}
	mode := "tor"
	if e == nil && string(raw) != "tor" {
		for _, v := range []string{"auto", "relay", "auto-direct", "direct"} {
			if string(raw) == "v2:"+v+":"+s.cfg.Network.GenesisID {
				mode = privateFileRoute(v)
				break
			}
		}
	}
	s.applyFileMode(mode)
}

func (s *Service) applyFileMode(mode string) {
	s.node.SetRelayFiles(permitsRelay(mode))
	s.fileRoute.mode.Store(mode)
}

func (s *Service) SetFileTransport(mode string) error {
	if !validFileMode(mode) {
		return errors.New("choose Tor, Auto or Relay only")
	}
	s.op.RLock()
	defer s.op.RUnlock()
	s.fileRoute.edit.Lock()
	defer s.fileRoute.edit.Unlock()
	if e := s.assertRunning(); e != nil {
		return e
	}
	if !s.publicTestnet {
		return errors.New("file route selection requires a verified public network profile")
	}
	path := filepath.Join(s.dir, fileRouteName)
	s.applyFileMode(mode)
	saved := "tor"
	if s.fileRoute.current() != "tor" {
		saved = "v2:" + s.fileRoute.current() + ":" + s.cfg.Network.GenesisID
	}
	if e := localfs.AtomicWrite(path, []byte(saved)); e != nil {
		s.applyFileMode("tor")
		if remove := os.Remove(path); remove != nil && !os.IsNotExist(remove) {
			return errors.New("Tor active now. Previous file preference could not be cleared. Check settings on restart.")
		}
		return fmt.Errorf("Tor active. Could not save file mode: %w", e)
	}
	s.log("My Files mode: " + s.fileRoute.current() + ". Wallet and consensus remain on the private mesh.")
	s.notifyStorageQueue()
	return nil
}

func (s *Service) withFileTransport(ctx context.Context) context.Context {
	return p2p.WithFileRoute(ctx, s.fileRoute.current())
}
func (f *fileRecord) uploadMode() string {
	if f.DirectFiles {
		return "tor"
	}
	return privateFileRoute(f.FileMode)
}
func (s *Service) fileRoutePaused(f *fileRecord) bool {
	return f.uploadMode() == "relay" && !permitsRelay(s.fileRoute.current())
}
func (s *Service) activeUploadMode(f *fileRecord) string {
	m := f.uploadMode()
	if m == "auto" && !permitsRelay(s.fileRoute.current()) {
		m = "tor"
	}
	return m
}

func fileHostCount(f *fileRecord) int {
	ids := make(map[string]struct{})
	for _, a := range f.Lease.Assignments {
		ids[a.PeerID] = struct{}{}
	}
	return len(ids)
}

func (s *Service) puzzleStatus(f *fileRecord, status string) string {
	if !f.Puzzle || f.Deletion != nil || f.NeedsQuote {
		return status
	}
	label := map[string]string{"tor": "Tor", "relay": "Relay only", "auto": "Auto"}[f.uploadMode()]
	if !f.QueuedUpload && f.PendingUpload == nil && (f.DirectFiles || f.FileMode == "auto-direct") {
		label = "Previous upload"
	}
	if f.QueuedUpload || f.PendingUpload != nil {
		if s.fileRoutePaused(f) {
			return "Upload pending · " + label + " paused · enable this route to resume"
		}
		return status + " · " + label
	}
	if f.SavedNanos > 0 {
		rate := float64(uploadWireBytes(f.Lease)) * 1e9 / float64(f.SavedNanos)
		if rate >= 1e6 {
			label += fmt.Sprintf(" · %.2f MB/s saved", rate/1e6)
		} else {
			label += fmt.Sprintf(" · %.1f kB/s saved", rate/1e3)
		}
	}
	n := fileHostCount(f)
	if f.Lease.SpreadRoute != "" {
		label += fmt.Sprintf(" · automatic copies enabled (up to %d hosts) · initial placement", n+f.Lease.SpreadBuckets())
	}
	if f.Lease.RecoveryHosts != 0 {
		return fmt.Sprintf("%s · %s · %d parts across %d hosts · recover from any %d", status, label, len(f.Placements), n, policy.RecoveryData(n))
	}
	if f.KeepEncrypted {
		return fmt.Sprintf("%s · %s · %d parts across %d %s · encrypted backup on upload device", status, label, len(f.Placements), n, map[bool]string{true: "host", false: "hosts"}[n == 1])
	}
	if n == 1 {
		return status + " · " + label + " · 1 host holds all encrypted parts · no redundancy"
	}
	return fmt.Sprintf("%s · %s · %d parts across %d hosts · all parts required", status, label, len(f.Placements), n)
}

// Restoring a catalog must not promote a legacy replica map into a puzzle
// or permit ordinary replica repair to expand a split file.
func validPuzzlePlacement(f *fileRecord, m *filecrypto.Manifest) bool {
	if m.RecoveryHosts != f.Lease.RecoveryHosts || (m.RecoveryHosts > 0 && f.KeepEncrypted) || len(f.Lease.StandbyPeers) != 0 || f.Lease.AutoRepair || f.RepairTarget != nil || f.RevisionPending || f.PlacementsDirty ||
		len(f.Lease.Assignments) != len(m.Shards) || len(f.Placements) != len(m.Shards) || fileHostCount(f) > policy.MaxUploadHosts {
		return false
	}
	holders := make(map[string]rewards.Assignment, len(m.Shards))
	for _, a := range f.Lease.Assignments {
		holders[a.Hash] = a
	}
	for i, sh := range m.Shards {
		a, ok := holders[sh.Hash]
		placement := f.Placements[i]
		if m.RecoveryHosts > 0 && f.Lease.Assignments[i].Hash != sh.Hash {
			return false
		}
		if !ok || int(a.Size) != sh.Size || placement.Hash != sh.Hash || placement.Copies != 1 || len(placement.Replicas) != 1 || placement.Replicas[0].PeerID != a.PeerID {
			return false
		}
		delete(holders, sh.Hash)
	}
	return len(holders) == 0
}
