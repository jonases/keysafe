package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

// Encrypt seals plaintext with AES-256-GCM and returns ciphertext and nonce
func Encrypt(key, plaintext []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("AES-256 needs a 32-byte key")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}

	return gcm.Seal(nil, nil, plaintext, nil), nil
}
