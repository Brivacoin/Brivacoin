// Package repair tracks directly observed outages and repairs acknowledged
// ciphertext replicas. A DHT lookup miss is never treated as proof of downtime.
package repair

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

const (
	RepairDelay              = 48 * time.Hour
	DefaultMaxObservationGap = 5 * time.Minute
	maxTrackedPeers          = 10000
	maxTrackerFile           = 4 << 20
)

type Observation struct {
	FirstFailure    time.Time `json:"first_failure,omitempty"`
	LastObservation time.Time `json:"last_observation"`
	Online          bool      `json:"online"`
}

type Tracker struct {
	mu     sync.Mutex
	maxGap time.Duration
	peers  map[string]Observation
}

func NewTracker(maxObservationGap time.Duration) *Tracker {
	if maxObservationGap <= 0 {
		maxObservationGap = DefaultMaxObservationGap
	}
	return &Tracker{maxGap: maxObservationGap, peers: make(map[string]Observation)}
}

// Observe records a completed active probe. A successful response resets the
// outage. Missing observations, a clock rollback or a long process suspension
// reset the timer, so 48 hours powered off on the client is not evidence that a
// host was continuously offline for those 48 hours.
func (t *Tracker) Observe(peerID string, online bool, now time.Time) error {
	if _, err := peer.Decode(peerID); err != nil {
		return errors.New("invalid observation peer ID")
	}
	if now.IsZero() {
		return errors.New("invalid observation time")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	old, exists := t.peers[peerID]
	if !exists && len(t.peers) >= maxTrackedPeers {
		return errors.New("too many tracked peers")
	}
	current := Observation{Online: online, LastObservation: now.UTC()}
	if !online {
		current.FirstFailure = now.UTC()
		if exists && !old.Online && !old.FirstFailure.IsZero() && !now.Before(old.LastObservation) && now.Sub(old.LastObservation) <= t.maxGap {
			current.FirstFailure = old.FirstFailure
		}
	}
	t.peers[peerID] = current
	return nil
}

// OfflineFor returns zero when the last probe is stale. It reports observed
// unavailability from this node's perspective, not global network consensus.
func (t *Tracker) OfflineFor(peerID string, now time.Time) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	o, ok := t.peers[peerID]
	if !ok || o.Online || o.FirstFailure.IsZero() || now.Before(o.LastObservation) || now.Sub(o.LastObservation) > t.maxGap {
		return 0
	}
	return now.Sub(o.FirstFailure)
}
func (t *Tracker) Eligible(peerID string, now time.Time) bool {
	return t.OfflineFor(peerID, now) >= RepairDelay
}

type trackerFile struct {
	Version int                    `json:"version"`
	Peers   map[string]Observation `json:"peers"`
}

// Save atomically replaces a private metadata file. Use a private application
// directory; callers must not pass untrusted network-supplied paths.
func (t *Tracker) Save(path string) error {
	t.mu.Lock()
	data, err := json.Marshal(trackerFile{Version: 1, Peers: t.peers})
	t.mu.Unlock()
	if err != nil {
		return err
	}
	if len(data) > maxTrackerFile {
		return errors.New("tracker file too large")
	}
	if info, e := os.Lstat(path); e == nil && !info.Mode().IsRegular() {
		return errors.New("tracker destination is not a regular file")
	} else if e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	dir := filepath.Dir(path)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".uptime-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err = f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	// Directory sync is best effort on operating systems/filesystems that do
	// not implement it; the file itself has already been durably flushed.
	if d, e := os.Open(dir); e == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func LoadTracker(path string, maxObservationGap time.Duration) (*Tracker, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxTrackerFile {
		return nil, errors.New("invalid tracker file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxTrackerFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxTrackerFile {
		return nil, errors.New("tracker file too large")
	}
	var state trackerFile
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err = d.Decode(&state); err != nil {
		return nil, err
	}
	var extra any
	if err = d.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing tracker data")
	}
	if state.Version != 1 || len(state.Peers) > maxTrackedPeers {
		return nil, errors.New("invalid tracker state")
	}
	for id, o := range state.Peers {
		if _, err = peer.Decode(id); err != nil {
			return nil, errors.New("invalid tracked peer ID")
		}
		if o.LastObservation.IsZero() || (!o.Online && (o.FirstFailure.IsZero() || o.FirstFailure.After(o.LastObservation))) || (o.Online && !o.FirstFailure.IsZero()) {
			return nil, errors.New("invalid tracked times")
		}
	}
	t := NewTracker(maxObservationGap)
	if state.Peers != nil {
		t.peers = state.Peers
	}
	return t, nil
}
