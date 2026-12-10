package chainnet

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"brivacoin.local/ibr/internal/localfs"
	"brivacoin.local/ibr/pkg/parcel"
	"brivacoin.local/ibr/pkg/wallet"

	"github.com/libp2p/go-libp2p/core/peer"
)

func (s *Service) validContact(c parcel.Contact) error {
	if len(c.Addresses) != 0 {
		return errors.New("contact embeds a route")
	}
	if _, err := peer.Decode(c.PeerID); err != nil {
		return err
	}
	return c.Verify(GenesisID(s.Ledger.Config()))
}
func (s *Service) directoryPath(address string) string {
	return filepath.Join(filepath.Dir(s.LedgerPath), "wallet-directory", address)
}
func (s *Service) cachedContact(address string) (parcel.Contact, error) {
	if s.LedgerPath == "" || !wallet.ValidateAddress(address) {
		return parcel.Contact{}, errors.New("invalid contact lookup")
	}
	b, err := localfs.Read(s.directoryPath(address), parcel.MaxContact)
	if err != nil {
		return parcel.Contact{}, err
	}
	c, err := parcel.DecodeContact(string(b), GenesisID(s.Ledger.Config()))
	if err != nil {
		return c, err
	}
	if wallet.AddressFromPublicKey(c.PublicKey) != address {
		return c, errors.New("incorrect contact")
	}
	return c, s.validContact(c)
}
func (s *Service) cacheContact(c parcel.Contact) error {
	if s.LedgerPath == "" {
		return errors.New("contact directory unavailable")
	}
	if err := s.validContact(c); err != nil {
		return err
	}
	s.directoryMu.Lock()
	defer s.directoryMu.Unlock()
	path := s.directoryPath(wallet.AddressFromPublicKey(c.PublicKey))
	code, err := c.Encode()
	if err != nil {
		return err
	}
	b, err := localfs.Read(path, parcel.MaxContact)
	if err == nil && bytes.Equal(b, []byte(code)) {
		if st, e := os.Stat(path); e == nil && time.Since(st.ModTime()) > 24*time.Hour {
			now := time.Now()
			return os.Chtimes(path, now, now)
		}
		return nil
	}
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if os.IsNotExist(err) {
		files, e := os.ReadDir(filepath.Dir(path))
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		if len(files) >= 4096 {
			// Sample to bound the cost of rotating a full directory. Fresh
			// announcements preserve actively reachable wallets.
			oldest := ""
			var t time.Time
			for i := 0; i < 16; i++ {
				file := files[rand.IntN(len(files))]
				if !wallet.ValidateAddress(file.Name()) {
					continue
				}
				stat, e := file.Info()
				if e == nil && (oldest == "" || stat.ModTime().Before(t)) {
					oldest = file.Name()
					t = stat.ModTime()
				}
			}
			if oldest == "" {
				return errors.New("wallet directory cannot free a slot")
			}
			if e = os.Remove(s.directoryPath(oldest)); e != nil {
				return e
			}
		}
	}
	return localfs.AtomicWrite(path, []byte(code))
}
func (s *Service) publishContact() {
	c, err := s.Contact()
	if err != nil {
		return
	}
	peers := s.Node.Host().Network().Peers()
	for i, id := range peers {
		if i >= 128 || s.ctx.Err() != nil {
			return
		}
		ctx, cancel := context.WithTimeout(s.ctx, 2*time.Second)
		_, _ = s.call(ctx, id.String(), request{Method: "announce-contact", MailContact: &c})
		cancel()
	}
}
