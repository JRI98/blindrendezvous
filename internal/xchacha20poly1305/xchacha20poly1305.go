package xchacha20poly1305

import (
	"crypto/rand"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	KeySize   = chacha20poly1305.KeySize
	NonceSize = chacha20poly1305.NonceSizeX
	Overhead  = chacha20poly1305.Overhead
)

// Encrypt encrypts data with key and authenticates non-empty additionalData using XChaCha20-Poly1305.
func Encrypt(data, key, additionalData []byte) ([]byte, error) {
	if len(additionalData) == 0 {
		return nil, errors.New("additionalData must not be nil or empty")
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	return aead.Seal(nonce, nonce, data, additionalData), nil
}

// Decrypt decrypts data encrypted by Encrypt and verifies non-empty additionalData.
func Decrypt(data, key, additionalData []byte) ([]byte, error) {
	if len(additionalData) == 0 {
		return nil, errors.New("additionalData must not be nil or empty")
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}

	nonceSize := aead.NonceSize()
	if len(data) < nonceSize+aead.Overhead() {
		return nil, errors.New("ciphertext too short")
	}

	return aead.Open(nil, data[:nonceSize], data[nonceSize:], additionalData)
}
