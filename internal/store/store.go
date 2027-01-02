package store

import (
	"context"
	"errors"
	"sync"
)

// current implementation for in memory store
type KeyStoreInMemory struct {
	mu   sync.RWMutex
	keys map[string][]byte
}

// NewKeyStore initializes the key store
func NewKeyStore() *KeyStoreInMemory {
	return &KeyStoreInMemory{keys: make(map[string][]byte)}
}

// KeyStoreConnector is used across API calls to access the key store
var KeyStoreConnector *KeyStoreInMemory

// SetupKeyStore initilizes the KeyStoreConnector variable
func SetupKeyStore() {
	KeyStoreConnector = NewKeyStore()
}

// SaveKey saves a key to the store
func (c *KeyStoreInMemory) SaveKey(ctx context.Context, keyID string, key []byte) error {

	c.mu.Lock()
	c.keys[keyID] = key
	c.mu.Unlock()

	return nil
}

// GetKey get a key from the store
func (c *KeyStoreInMemory) GetKey(ctx context.Context, keyID string) ([]byte, error) {

	c.mu.RLock()
	defer c.mu.RUnlock()
	if key := c.keys[keyID]; key != nil {
		return key, nil
	}

	return nil, errors.New("key not found")
}

// ListKeys list all keys from the store
func (c *KeyStoreInMemory) ListKeys(ctx context.Context) ([]string, error) {

	c.mu.RLock()
	var keys = make([]string, 0, len(c.keys))
	for k := range c.keys {
		keys = append(keys, k)
	}
	c.mu.RUnlock()

	return keys, nil
}

// KeyStore for plugging in different implementations to store keys
type KeyStore interface {
	SaveKey(ctx context.Context, keyID string, key []byte) error
	GetKey(ctx context.Context, keyID string) ([]byte, error)
	ListKeys(ctx context.Context) ([]string, error)
}
