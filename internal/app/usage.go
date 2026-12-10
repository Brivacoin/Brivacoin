package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/p2p"
)

const usageInterval = 5 * time.Second
const usageHour = int64(3600)

type TrafficHour struct {
	Start    int64 `json:"start"`
	Received int64 `json:"received"`
	Sent     int64 `json:"sent"`
}

type NodeUsage struct {
	partialSecond  time.Duration
	Since          int64         `json:"since"`
	RunningSeconds int64         `json:"runningSeconds"`
	Received       int64         `json:"received"`
	Sent           int64         `json:"sent"`
	Hours          []TrafficHour `json:"hours"`
}

func (u *NodeUsage) record(now time.Time, elapsed time.Duration, received, sent int64) {
	if elapsed > 0 && elapsed <= 3*usageInterval {
		elapsed += u.partialSecond
		u.RunningSeconds += int64(elapsed / time.Second)
		u.partialSecond = elapsed % time.Second
	}
	u.Received += received
	u.Sent += sent
	hour := now.Unix() / usageHour * usageHour
	cutoff := hour - (30*24-1)*usageHour
	keep := u.Hours[:0]
	for _, sample := range u.Hours {
		if sample.Start >= cutoff && sample.Start <= hour {
			keep = append(keep, sample)
		}
	}
	u.Hours = keep
	if received == 0 && sent == 0 {
		return
	}
	if len(u.Hours) == 0 || u.Hours[len(u.Hours)-1].Start != hour {
		u.Hours = append(u.Hours, TrafficHour{Start: hour})
	}
	last := &u.Hours[len(u.Hours)-1]
	last.Received += received
	last.Sent += sent
}

func readUsage(path string, now time.Time) (NodeUsage, error) {
	var usage NodeUsage
	data, err := localfs.Read(path, 256<<10)
	if errors.Is(err, os.ErrNotExist) {
		return NodeUsage{Since: now.Unix()}, nil
	}
	if err != nil {
		return usage, err
	}
	if err = json.Unmarshal(data, &usage); err != nil {
		return usage, err
	}
	if usage.Since <= 0 || len(usage.Hours) > 30*24 || usage.Received < 0 || usage.Sent < 0 || usage.RunningSeconds < 0 {
		return usage, errors.New("invalid local usage history")
	}
	for i, sample := range usage.Hours {
		if sample.Start < 0 || sample.Start%usageHour != 0 || sample.Received < 0 || sample.Sent < 0 || (i > 0 && usage.Hours[i-1].Start >= sample.Start) {
			return usage, errors.New("invalid local hourly traffic")
		}
	}
	return usage, nil
}

func (s *Service) trackUsage(ctx context.Context, dir string, n *p2p.Node) {
	defer s.wg.Done()
	path := filepath.Join(dir, "node-usage.json")
	previous := time.Now()
	usage, err := readUsage(path, previous)
	if err != nil {
		s.log("Local usage history could not be read.")
		return
	}
	var lastIn, lastOut int64
	lastSaved := previous
	warned := false
	sample := func(now time.Time, final bool) {
		in, out := n.Traffic()
		usage.record(now, now.Sub(previous), in-lastIn, out-lastOut)
		lastIn, lastOut, previous = in, out, now
		snapshot := usage
		snapshot.Hours = append([]TrafficHour(nil), usage.Hours...)
		s.mu.Lock()
		s.usage = &snapshot
		s.mu.Unlock()
		if !final && now.Sub(lastSaved) < time.Minute {
			return
		}
		data, err := json.Marshal(usage)
		if err == nil {
			err = localfs.AtomicWrite(path, data)
		}
		if err != nil && !warned {
			s.log("Local usage history could not be saved.")
		}
		warned = err != nil
		lastSaved = now
	}
	sample(previous, false)
	ticker := time.NewTicker(usageInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			sample(time.Now(), true)
			return
		case <-ticker.C:
			sample(time.Now(), false)
		}
	}
}
