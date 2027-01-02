package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

// Decrypt decrypts data with the appropriate key
func Decrypt(key, data []byte) ([]byte, error) {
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

	return gcm.Open(nil, nil, data, nil)
}
