package ledger

import (
	"crypto/ed25519"
	"errors"

	"brivacoin.local/ibr/pkg/wallet"
)

// Before any member may accept an open-network ballot, a quorum checks
// the independent evidence for its exact value. Carry those endorsements
// with the durable accepted proposal. Recovery can then use them even when
// the live proof window has elapsed. This signature cannot be used to vote.
func (c Config) approvalMessage(b Block) []byte {
	w := newCanonical("IBR/committee/open/v1/evidence")
	w.str(genesisHash(c))
	w.str(b.Hash())
	return w.Bytes()
}

func (c Config) SignApproval(b Block, signer *wallet.Wallet) (Attestation, error) {
	if !c.Rotating() || signer == nil || b.ChainID != c.ChainID || len(b.Approvals) != 0 || len(b.Certificate) != 0 || len(b.Signature) != 0 {
		return Attestation{}, errors.New("invalid evidence approval")
	}
	i, ok := c.CommitteeIndex(signer.PublicKey())
	if !ok {
		return Attestation{}, errors.New("approval requires an active signer")
	}
	return Attestation{Member: i, PublicKey: signer.PublicKey(), Signature: signer.Sign(c.approvalMessage(b))}, nil
}

func (c Config) VerifyApproval(b Block, a Attestation) bool {
	return c.Rotating() && b.ChainID == c.ChainID && a.Ballot == 0 && c.verifyAttestation(c.approvalMessage(b), a)
}

func (c Config) CheckApprovals(b Block) bool {
	if !c.Rotating() {
		return len(b.Approvals) == 0
	}
	if b.ChainID != c.ChainID || len(b.Approvals) < c.Quorum() || len(b.Approvals) > c.CommitteeSize() {
		return false
	}
	msg := c.approvalMessage(b)
	var seen [maxCommitteeMembers]bool
	for _, a := range b.Approvals {
		if a.Ballot != 0 || int(a.Member) >= len(seen) || seen[a.Member] || len(a.PublicKey) != ed25519.PublicKeySize || !c.verifyAttestation(msg, a) {
			return false
		}
		seen[a.Member] = true
	}
	return true
}
