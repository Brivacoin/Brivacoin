package chainnet

import (
	"context"
	"errors"
	"time"

	"brivacoin.local/ibr/pkg/parcel"
	"brivacoin.local/ibr/pkg/wallet"
)

// ResolveContact searches a bounded set of connected and discovered wallet
// peers. Their signed wallet/key bindings are checked against the address the
// user entered and the exact genesis. No local IP is serialized in the contact.
func (s *Service) ResolveContact(ctx context.Context, address string) (parcel.Contact, error) {
	if !wallet.ValidateAddress(address) {
		return parcel.Contact{}, errors.New("invalid recipient IBR address")
	}
	if address == s.wallet.Address() {
		return s.Contact()
	}
	if c, err := s.cachedContact(address); err == nil {
		return c, nil
	}
	ids := map[string]bool{}
	candidates := []string{}
	add := func(id string) {
		if id != s.Node.ID() && !ids[id] && len(candidates) < 128 {
			ids[id] = true
			candidates = append(candidates, id)
		}
	}
	for _, id := range s.Node.Host().Network().Peers() {
		add(id.String())
	}
	if found, err := s.Node.DiscoverContacts(ctx); err == nil {
		for _, p := range found {
			add(p.ID.String())
		}
	}
	for _, id := range candidates {
		if err := ctx.Err(); err != nil {
			return parcel.Contact{}, err
		}
		callCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		r, err := s.call(callCtx, id, request{Method: "contact"})
		cancel()
		if err == nil && r.Contact != nil && r.Contact.PeerID == id && len(r.Contact.Addresses) == 0 && r.Contact.Verify(GenesisID(s.Ledger.Config())) == nil && wallet.AddressFromPublicKey(r.Contact.PublicKey) == address {
			_ = s.cacheContact(*r.Contact)
			return *r.Contact, nil
		}
	}
	for _, id := range candidates {
		callCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		r, err := s.call(callCtx, id, request{Method: "lookup-contact", MailAddress: address})
		cancel()
		if err == nil && r.Contact != nil && wallet.AddressFromPublicKey(r.Contact.PublicKey) == address && s.validContact(*r.Contact) == nil {
			_ = s.cacheContact(*r.Contact)
			return *r.Contact, nil
		}
		if ctx.Err() != nil {
			break
		}
	}
	return parcel.Contact{}, errors.New("no signed encryption key is available for this wallet; its owner must first connect and publish their contact")
}
