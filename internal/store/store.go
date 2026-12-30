package store

import (
	"context"
	"errors"
	"sync"
)

type KeyStoreInMemory struct {
	mu   sync.RWMutex
	keys map[string][]byte
}

func NewKeyStore() *KeyStoreInMemory {
	return &KeyStoreInMemory{keys: make(map[string][]byte)}
}

var KeyStoreConnector *KeyStoreInMemory

func SetupKeyStore() {
	KeyStoreConnector = NewKeyStore()
}

func (c *KeyStoreInMemory) SaveKey(ctx context.Context, keyID string, key []byte) error {

	c.mu.Lock()
	c.keys[keyID] = key
	c.mu.Unlock()

	return nil
}

func (c *KeyStoreInMemory) GetKey(ctx context.Context, keyID string) ([]byte, error) {

	c.mu.RLock()
	if key := c.keys[keyID]; key != nil {
		return key, nil
	}
	c.mu.RUnlock()

	return nil, errors.New("key not found")
}

func (c *KeyStoreInMemory) ListKeys(ctx context.Context) ([]string, error) {

	var keys []string

	c.mu.RLock()
	for k := range c.keys {
		keys = append(keys, k)
	}
	c.mu.RUnlock()

	return keys, nil
}

type KeyStore interface {
	SaveKey(ctx context.Context, keyID string, key []byte) error
	GetKey(ctx context.Context, keyID string) ([]byte, error)
	ListKeys(ctx context.Context) ([]string, error)
}
