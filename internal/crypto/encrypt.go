package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
)

// Encrypt seals plaintext with AES-256-GCM and returns nonce||ciphertext||tag.
func Encrypt(key, plaintext []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, errors.New("AES-256 needs a 32-byte key")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCMWithRandomNonce(block)
	// gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	// log.Println("gcm.NonceSize()", gcm.NonceSize(), "gcm.Overhead()", gcm.Overhead())

	return gcm.Seal(nil, nil, plaintext, nil), nil
}

// Decrypt opens a value produced by Encrypt.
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

func MakeKey() {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		log.Fatal(err)
	}
	msg := []byte("Hello, AES-256 in Go!")
	sealed, err := Encrypt(key, msg)
	if err != nil {
		log.Fatal(err)
	}
	// fmt.Println("plaintext bytes:", len(msg), "sealed bytes:", len(sealed))
	// fmt.Println("sealed hex:", hex.EncodeToString(sealed))

	plain, err := Decrypt(key, sealed)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("decrypted:", string(plain))

}
