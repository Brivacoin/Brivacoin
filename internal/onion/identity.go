package onion

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base32"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"brivacoin.local/ibr/internal/localfs"
)

// Tor stores its Ed25519 secret in the expanded SHA-512 format rather than the
// 32-byte seed representation used by crypto/ed25519.
func ParticipantHostname(seed [32]byte) string {
	key := ed25519.NewKeyFromSeed(seed[:])
	defer clear(key)
	pub := key[32:]
	input := append([]byte(".onion checksum"), pub...)
	sum := sha3.Sum256(append(input, 3))
	buf := append(append([]byte(nil), pub...), sum[:2]...)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(append(buf, 3))) + ".onion"
}

// InstallParticipantIdentity is idempotent. Refuse to replace an existing
// different service key; test identities and ordinary wallet state stay isolated.
func InstallParticipantIdentity(dir string, seed [32]byte) error {
	defer clear(seed[:])
	service := filepath.Join(dir, "tor-participant", "service")
	if err := localfs.PrivateDir(service); err != nil {
		return err
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	defer clear(priv)
	exp := sha512.Sum512(seed[:])
	defer clear(exp[:])
	exp[0] &= 248
	exp[31] &= 63
	exp[31] |= 64
	keyfile := func(kind string, key []byte) []byte {
		buf := make([]byte, 32, len(key)+32)
		copy(buf, "== ed25519v1-"+kind+": type0 ==")
		return append(buf, key...)
	}
	secret := keyfile("secret", exp[:])
	defer clear(secret)
	for _, item := range []struct {
		name string
		data []byte
	}{{"hs_ed25519_secret_key", secret}, {"hs_ed25519_public_key", keyfile("public", priv[32:])}, {"hostname", []byte(ParticipantHostname(seed) + "\n")}} {
		path := filepath.Join(service, item.name)
		saved, err := localfs.Read(path, 256)
		if os.IsNotExist(err) {
			if err = localfs.WriteNew(path, item.data); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		equal := bytes.Equal(saved, item.data)
		clear(saved)
		if !equal {
			return errors.New("existing Tor service differs from this test kit")
		}
	}
	return nil
}
