package crypto

import (
	"crypto/rand"
	"errors"
)

// GenerateKey generates a new AES-256 Key
func GenerateKey() ([]byte, error) {

	aesKey := make([]byte, 32)
	if _, err := rand.Read(aesKey); err != nil {
		return nil, errors.New("failed to generate random key")
	}

	return aesKey, nil
}
