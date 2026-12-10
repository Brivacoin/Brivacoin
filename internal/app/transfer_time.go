package app

import (
	"time"

	"brivacoin.local/ibr/pkg/rewards"
)

// uploadWireBytes includes every paid replica; size on disk alone can
// underestimate the upload time by a factor of four.
func uploadWireBytes(lease rewards.Lease) int64 {
	var total int64
	for _, assignment := range lease.Assignments {
		total += int64(assignment.Size)
	}
	return total
}

func (s *Service) storageTransferTimeout(wireBytes int64) time.Duration {
	const setup = 30 * time.Minute
	const maxDuration = 24 * time.Hour
	const bytesPerSecond = int64(128_000)
	if wireBytes <= 0 || s.cfg.Network.Transport == "" {
		return setup
	}
	seconds := wireBytes / bytesPerSecond
	if wireBytes%bytesPerSecond != 0 {
		seconds++
	}
	if seconds >= int64((maxDuration-setup)/time.Second) {
		return maxDuration
	}
	return setup + time.Duration(seconds)*time.Second
}
