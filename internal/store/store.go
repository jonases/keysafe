package storage

import "context"

type KeyStore interface {
	SaveKey(ctx context.Context, keyID string, key []byte) error
	GetKey(ctx context.Context, keyID string) ([]byte, error)
	ListKeys(ctx context.Context) ([]string, error)
}
