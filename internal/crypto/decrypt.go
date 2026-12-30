package crypto

import (
	"crypto/aes"
	"crypto/cipher"
)

// Decrypt opens a value produced by Encrypt
func Decrypt(key, data []byte) ([]byte, error) {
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
