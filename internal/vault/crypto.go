// Package vault is ca-vault: the CA's key material and revocation ledger, encrypted at rest.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
)

const (
	keyLen     = 32
	nonceLen   = 12
	wrappedLen = nonceLen + keyLen + 16
)

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func sealWith(key, plain []byte, name string) ([]byte, error) {
	a, err := gcm(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceLen)
	rand.Read(nonce)
	return a.Seal(nonce, nonce, plain, []byte(name)), nil
}

func openWith(key, sealed []byte, name string) ([]byte, error) {
	a, err := gcm(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < nonceLen {
		return nil, errors.New("ciphertext too short")
	}
	return a.Open(nil, sealed[:nonceLen], sealed[nonceLen:], []byte(name))
}

// seal encrypts plain under a fresh data key wrapped by kek. name is authenticated, so files cannot be swapped.
func seal(kek, plain []byte, name string) ([]byte, error) {
	dek := make([]byte, keyLen)
	rand.Read(dek)
	wrapped, err := sealWith(kek, dek, name)
	if err != nil {
		return nil, err
	}
	body, err := sealWith(dek, plain, name)
	if err != nil {
		return nil, err
	}
	return append(wrapped, body...), nil
}

func open(kek, sealed []byte, name string) ([]byte, error) {
	if len(sealed) < wrappedLen {
		return nil, errors.New("ciphertext too short")
	}
	dek, err := openWith(kek, sealed[:wrappedLen], name)
	if err != nil {
		return nil, err
	}
	return openWith(dek, sealed[wrappedLen:], name)
}
