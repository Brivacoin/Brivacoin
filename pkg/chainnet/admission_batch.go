package chainnet

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"brivacoin.local/ibr/pkg/storage"
	"brivacoin.local/ibr/pkg/wallet"
)

const maxAdmissionBatch = 4

type admissionItem struct {
	Hash string `json:"hash"`
	Size uint32 `json:"size"`
}
type admissionBatch struct {
	Owner string          `json:"owner"`
	Lease string          `json:"lease"`
	Items []admissionItem `json:"items"`
}

// The response commits to the exact ordered set, not just its lease ID.
// A single-shard acknowledgement is never evidence of batch admission.
func (b *admissionBatch) receipt(host string) string {
	raw, _ := json.Marshal(b)
	h := sha256.New()
	h.Write([]byte("IBR/preview/admission-batch/1\x00" + host + "\x00"))
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}
func (b *admissionBatch) check(host string, authorize func(string, string, string, string, uint32) error) response {
	reject := response{Error: "storage batch admission rejected"}
	if b == nil || host == "" || !wallet.ValidateAddress(b.Owner) || !canonicalID(b.Lease) || len(b.Items) < 2 || len(b.Items) > maxAdmissionBatch {
		return reject
	}
	seen := make(map[string]bool, len(b.Items))
	for _, v := range b.Items {
		if seen[v.Hash] || !canonicalID(v.Hash) || v.Size == 0 || v.Size > storage.ShardSize {
			return reject
		}
		seen[v.Hash] = true
	}
	for _, v := range b.Items {
		if authorize(b.Owner, host, b.Lease, v.Hash, v.Size) != nil {
			return reject
		}
	}
	return response{Accepted: b.receipt(host)}
}

func (s *Service) authorizeBatch(req request, host string) response {
	if !s.authorityEngine() || req.Organizer != nil || req.Upload != nil || !s.Ledger.Config().IsCommittee() {
		return response{Error: "invalid batch admission"}
	}
	return req.AdmissionBatch.check(host, s.Engine.AuthorizeUpload)
}

type admissionWaiter struct {
	ctx    context.Context
	item   admissionItem
	result chan error
}

type admissionKey struct{ uploader, lease string }
type admissionGroup struct{ items []admissionWaiter }
type admissionQueue struct {
	mu      sync.Mutex
	waiting map[admissionKey]*admissionGroup
	permits chan struct{}
}

// Coalesce only requests from one authenticated uploader for one lease at
// this host. Closing/cancelling one stream must not cancel the other streams.
func (q *admissionQueue) admit(ctx context.Context, s *Service, key admissionKey, item admissionItem) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	w := admissionWaiter{ctx: ctx, item: item, result: make(chan error, 1)}
	q.mu.Lock()
	g := q.waiting[key]
	leader := g == nil
	if leader {
		g = &admissionGroup{}
		q.waiting[key] = g
	}
	g.items = append(g.items, w)
	if len(g.items) == maxAdmissionBatch {
		delete(q.waiting, key)
	}
	q.mu.Unlock()
	if leader {
		// Run inline: the incoming stream owns the lifetime of this work.
		work, cancel := context.WithTimeout(s.ctx, 14*time.Second)
		defer cancel()
		select {
		case q.permits <- struct{}{}:
			defer func() { <-q.permits }()
		case <-work.Done():
			for _, x := range q.take(key, g) {
				x.result <- work.Err()
			}
			return work.Err()
		}
		// Identity and roster discovery usually take longer than the gap
		// between parallel shard headers. Give very fast LAN peers 3 ms.
		start := time.Now()
		lookup, err := s.lookupUpload(work, key.uploader, key.lease)
		if left := 3*time.Millisecond - time.Since(start); err == nil && left > 0 {
			select {
			case <-time.After(left):
			case <-work.Done():
				err = work.Err()
			}
		}
		pending := q.take(key, g)
		batch := &admissionBatch{Owner: lookup.owner, Lease: key.lease}
		for _, x := range pending {
			if x.ctx.Err() == nil {
				batch.Items = append(batch.Items, x.item)
			}
		}
		approved := false
		if err == nil && len(batch.Items) > 1 {
			req := request{Method: "authorize-upload-batch", AdmissionBatch: batch}
			approved = s.storageQuorumWithMembers(work, req, batch.receipt(s.Node.ID()), lookup.members) == nil
		}
		for _, x := range pending {
			e := x.ctx.Err()
			if e == nil {
				e = err
			}
			if e == nil && !approved {
				// Older validators and rejected batches fall back to a fresh
				// individual quorum for each item. Never reuse an approval.
				single := request{Method: "authorize-upload", Upload: &UploadAdmission{Owner: lookup.owner, LeaseID: key.lease, Hash: x.item.Hash, Size: x.item.Size}}
				e = s.storageQuorumWithMembers(work, single, key.lease, lookup.members)
			}
			x.result <- e
		}
	}
	select {
	case e := <-w.result:
		return e
	case <-ctx.Done():
		return ctx.Err()
	case <-s.ctx.Done():
		return errors.New("storage service closed")
	}
}
func (q *admissionQueue) take(key admissionKey, g *admissionGroup) []admissionWaiter {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.waiting[key] == g {
		delete(q.waiting, key)
	}
	return g.items
}
