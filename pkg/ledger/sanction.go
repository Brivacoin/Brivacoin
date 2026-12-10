package ledger

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"brivacoin.local/ibr/pkg/wallet"
)

// A second commitment is actionable only against a matching signature on the
// already certified block. Different peers may keep different certificates. A timeout, different ballot, rejected block,
// software version or unsigned accusation never establishes equivocation.
type Penalty struct {
	Height    uint64 `json:"height"`
	Member    uint16 `json:"member"`
	Key       string `json:"public_key"`
	Ballot    uint64 `json:"ballot"`
	Original  string `json:"original_signature"`
	Hash      string `json:"other_hash"`
	Signature string `json:"other_signature"`
}

func (p Penalty) digest() string {
	w := newCanonical("IBR/penalty/equivocation/v1")
	w.u64(p.Height)
	if p.Member < 255 {
		w.u8(uint8(p.Member))
	} else {
		w.u8(255)
		w.u64(uint64(p.Member))
	}
	w.str(p.Key)
	w.u64(p.Ballot)
	w.str(p.Original)
	w.str(p.Hash)
	w.str(p.Signature)
	h := sha256.Sum256(w.Bytes())
	return hex.EncodeToString(h[:])
}

func voteCommitment(genesis string, height uint64, parent, hash string, ballot uint64) []byte {
	w := newCanonical("IBR/committee/open/commit/v1")
	w.str(genesis)
	w.u64(height)
	w.str(parent)
	w.str(hash)
	w.u64(ballot)
	return w.Bytes()
}

func (l *Ledger) Banned(address string) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.cfg.Rotating() && l.state.Accounts[address].Banned
}

func (l *Ledger) offenderLocked(p Penalty) (string, error) {
	bad := errors.New("missing or invalid competing signed commitments")
	if !l.cfg.Rotating() || p.Height == 0 || p.Height > uint64(len(l.blocks)) || !validHash(p.Hash) ||
		len(p.Key) != 2*ed25519.PublicKeySize || len(p.Original) != 2*ed25519.SignatureSize || len(p.Signature) != 2*ed25519.SignatureSize {
		return "", bad
	}
	pub, e1 := hex.DecodeString(p.Key)
	first, e2 := hex.DecodeString(p.Original)
	second, e3 := hex.DecodeString(p.Signature)
	if e1 != nil || e2 != nil || e3 != nil || hex.EncodeToString(pub) != p.Key || hex.EncodeToString(first) != p.Original || hex.EncodeToString(second) != p.Signature {
		return "", bad
	}
	cfg := l.configAtParentLocked(p.Height)
	member, ok := cfg.CommitteeIndex(pub)
	if !ok || member != p.Member || !cfg.validBallot(p.Ballot) {
		return "", bad
	}
	b := l.blocks[p.Height-1]
	hash := b.Hash()
	genesis := genesisHash(cfg)
	if p.Hash == hash || !ed25519.Verify(pub, voteCommitment(genesis, b.Height, b.PreviousHash, hash, p.Ballot), first) ||
		!ed25519.Verify(pub, voteCommitment(genesis, b.Height, b.PreviousHash, p.Hash, p.Ballot), second) {
		return "", bad
	}
	addr := wallet.AddressFromPublicKey(pub)
	if l.state.Accounts[addr].Banned {
		return "", errors.New("sanction already recorded")
	}
	return addr, nil
}

func (l *Ledger) MakePenaltyBlock(p Penalty) (Block, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if _, e := l.offenderLocked(p); e != nil {
		return Block{}, e
	}
	return Block{Version: ProtocolVersion, ChainID: l.cfg.ChainID, Height: l.state.Height + 1, PreviousHash: l.state.Tip, RewardIndex: l.state.RewardedSlots, Slot: l.state.LastSlot, Penalty: &p}, nil
}
func (l *Ledger) applyPenalty(b Block, _ time.Time) (State, map[string]Amount, error) {
	if b.Rotation != nil || b.Slot != l.state.LastSlot || b.WelcomeAddress != "" || len(b.VerifiedHosts) != 0 || len(b.Transactions) != 0 {
		return State{}, nil, errors.New("invalid penalty block")
	}
	addr, err := l.offenderLocked(*b.Penalty)
	if err != nil {
		return State{}, nil, err
	}
	next := cloneState(l.state)
	a := next.Accounts[addr]
	a.Banned = true
	next.Accounts[addr] = a
	next.Tip = b.Hash()
	next.Height = b.Height
	return next, map[string]Amount{}, nil
}

func (l *Ledger) checkSanctions(b Block) error {
	for _, t := range b.Transactions {
		if l.state.Accounts[t.Sender()].Banned {
			return errors.New("suspended signing address")
		}
	}
	for _, h := range b.VerifiedHosts {
		if l.state.Accounts[h.Address].Banned {
			return errors.New("suspended proof provider")
		}
	}
	if l.state.Accounts[b.WelcomeAddress].Banned {
		return errors.New("suspended activation")
	}
	return nil
}

// Return only unambiguous, confirmed *storage* contracts. A signed delivery,
// unrelated funds transfer or third party payment cannot authorize deletion.
func (l *Ledger) SanctionedContracts() map[string]string {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if !l.cfg.Rotating() {
		return nil
	}
	var result map[string]string
	for id, owner := range l.index.contracts {
		if owner != "" && l.state.Accounts[owner].Banned {
			if result == nil {
				result = map[string]string{}
			}
			result[id] = owner
		}
	}
	for payer := range l.index.otherPayers {
		delete(result, payer.id)
	}
	return result
}
