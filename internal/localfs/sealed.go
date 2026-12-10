package localfs

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"

	"golang.org/x/crypto/hkdf"
)

const envelopeMagic = "IBRLOCAL2"

// Seal encrypts app-private metadata with a fresh random salt and nonce. It uses
// a different derivation domain from wallet signing and file-content keys.
// The ledger does not hold the catalog decryption key.
func Seal(seed, plaintext []byte, purpose string) ([]byte, error) {
	if len(seed) != 64 || len(purpose) == 0 || len(purpose) > 128 {
		return nil, errors.New("invalid local encryption input")
	}
	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	aead, err := localAEAD(seed, salt, purpose)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	header := append([]byte(envelopeMagic), salt...)
	header = append(header, nonce...)
	return append(header, aead.Seal(nil, nonce, plaintext, append([]byte(purpose), header...))...), nil
}

func Open(seed, data []byte, purpose string) ([]byte, error) {
	if len(purpose) == 0 || len(purpose) > 128 {
		return nil, errors.New("invalid local encryption purpose")
	}
	const headerSize = len(envelopeMagic) + 32 + 12
	if len(seed) != 64 || len(data) < headerSize+16 || !bytes.Equal(data[:len(envelopeMagic)], []byte(envelopeMagic)) {
		return nil, errors.New("invalid encrypted local file")
	}
	header := data[:headerSize]
	salt := data[len(envelopeMagic) : len(envelopeMagic)+32]
	nonce := data[headerSize-12 : headerSize]
	aead, err := localAEAD(seed, salt, purpose)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, data[headerSize:], append([]byte(purpose), header...))
	if err != nil {
		return nil, errors.New("local metadata authentication failed")
	}
	return plain, nil
}

func localAEAD(seed, salt []byte, purpose string) (cipher.AEAD, error) {
	key := make([]byte, 32)
	defer clear(key)
	if _, err := io.ReadFull(hkdf.New(sha256.New, seed, salt, []byte("IBR/local-state/v2/"+purpose)), key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
