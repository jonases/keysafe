package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"
	"uuid"

	"github.com/jonases/keysafe/internal/crypto"
)

type Item struct {
	ID, Name string
}

type newKey struct {
	KeyID string `json:"key_id,omitempty"`
	Key   string `json:"key,omitempty"`
}

type errResponse struct {
	Msg string `json:"msg"`
}

func httpResponse(ctx context.Context, w http.ResponseWriter, status int, data any, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		logger.ErrorContext(ctx, "failed to encode response", "error", err, "status", "failure")
	}
}

func ListKeys(w http.ResponseWriter, r *http.Request) {
	// ensure a slow connection gets closed. timeout should be set based on real performance data
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	logger := slog.With("op", r.Method+" "+r.URL.Path)

	keys, err := keyStore.ListKeys(ctx)
	if err != nil {
		logger.ErrorContext(ctx, "failed to list keys", "error", err.Error(), "status", "failure")
		httpResponse(ctx, w, http.StatusInternalServerError, &errResponse{Msg: "internal serverver error, please try again"}, logger)
		return
	}

	httpResponse(ctx, w, http.StatusOK, &ListKeysResponse{KeyIDs: keys}, logger)
	logger.InfoContext(ctx, "listed keys successfully", "status", "success")
}

func Encrypt(w http.ResponseWriter, r *http.Request) {
	// ensure a slow connection gets closed. timeout should be set based on real performance data
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	logger := slog.With("op", r.Method+" "+r.URL.Path)

	var req EncryptRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		logger.ErrorContext(ctx, "failed decoding json body", "error", err.Error(), "keyID", req.KeyID, "status", "failure")
		httpResponse(ctx, w, http.StatusBadRequest, &errResponse{Msg: "invalid request body"}, logger)
		return
	}

	key, err := keyStore.GetKey(ctx, req.KeyID)
	if err != nil {
		logger.ErrorContext(ctx, "failed to get key from cache", "error", err.Error(), "keyID", req.KeyID, "status", "failure")
		httpResponse(ctx, w, http.StatusBadRequest, &errResponse{Msg: "failed to get key from cache"}, logger)
		return
	}

	plaintext := make([]byte, base64.StdEncoding.DecodedLen(len(req.Plaintext)))
	n, err := base64.StdEncoding.Decode(plaintext, []byte(req.Plaintext))
	if err != nil {
		logger.ErrorContext(ctx, "failed decoding base64", "error", err.Error(), "keyID", req.KeyID, "status", "failure")
		httpResponse(ctx, w, http.StatusBadRequest, &errResponse{Msg: "failed decoding plaintext, ensure it is base64 encoded"}, logger)
		return
	}
	plaintext = plaintext[:n]

	ciphertext, err := crypto.Encrypt(key, plaintext)
	if err != nil {
		logger.ErrorContext(ctx, "failed encrypting plaintext", "error", err.Error(), "keyID", req.KeyID, "status", "failure")
		httpResponse(ctx, w, http.StatusBadRequest, &errResponse{Msg: "failed encrypting plaintext"}, logger)
		return
	}

	ciphertextBase64 := make([]byte, base64.StdEncoding.EncodedLen(len(ciphertext)))
	base64.StdEncoding.Encode(ciphertextBase64, ciphertext)

	httpResponse(ctx, w, http.StatusOK, &EncryptResponse{Ciphertext: string(ciphertextBase64)}, logger)
	logger.InfoContext(ctx, "encrypted successfully", "status", "success")
}

func Decrypt(w http.ResponseWriter, r *http.Request) {
	// ensure a slow connection gets closed. timeout should be set based on real performance data
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	logger := slog.With("op", r.Method+" "+r.URL.Path)

	var req DecryptRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		logger.ErrorContext(ctx, "failed decoding json body", "error", err.Error(), "keyID", req.KeyID, "status", "failure")
		httpResponse(ctx, w, http.StatusBadRequest, &errResponse{Msg: "invalid request body"}, logger)
		return
	}

	// get from key store
	key, err := keyStore.GetKey(ctx, req.KeyID)
	if err != nil {
		logger.ErrorContext(ctx, "failed to get key from cache", "error", err.Error(), "keyID", req.KeyID, "status", "failure")
		httpResponse(ctx, w, http.StatusBadRequest, &errResponse{Msg: "failed to get key from cache"}, logger)
		return
	}

	ciphertext := make([]byte, base64.StdEncoding.DecodedLen(len(req.Ciphertext)))
	n, err := base64.StdEncoding.Decode(ciphertext, []byte(req.Ciphertext))
	if err != nil {
		logger.ErrorContext(ctx, "failed decoding base64", "error", err.Error(), "keyID", req.KeyID, "status", "failure")
		httpResponse(ctx, w, http.StatusBadRequest, &errResponse{Msg: "failed decoding plaintext, ensure it is base64 encoded"}, logger)
		return
	}
	ciphertext = ciphertext[:n]

	plaintext, err := crypto.Decrypt(key, ciphertext)
	if err != nil {
		logger.ErrorContext(ctx, "failed decrypting ciphertext", "error", err.Error(), "keyID", req.KeyID, "status", "failure")
		httpResponse(ctx, w, http.StatusBadRequest, &errResponse{Msg: "failed decrypting ciphertext"}, logger)
		return
	}

	plaintextBase64 := make([]byte, base64.StdEncoding.EncodedLen(len(plaintext)))
	base64.StdEncoding.Encode(plaintextBase64, plaintext)

	httpResponse(ctx, w, http.StatusOK, &DecryptResponse{Plaintext: string(plaintextBase64)}, logger)
	logger.InfoContext(ctx, "decrypted successfully", "status", "success")
}

func CreateKey(w http.ResponseWriter, r *http.Request) {
	// ensure a slow connection gets closed. timeout should be set based on real performance data
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	logger := slog.With("op", r.Method+" "+r.URL.Path)

	// new AES-256 Key
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		logger.ErrorContext(ctx, "failed to generate random key", "error", err)
		return
	}

	// add to store
	id := uuid.New().String()
	keyStore.SaveKey(ctx, id, key)

	httpResponse(ctx, w, http.StatusOK, &newKey{KeyID: id}, logger)
	logger.InfoContext(ctx, "created key successfully", "status", "success")
}

type ListKeysResponse struct {
	KeyIDs []string `json:"keys,omitempty"`
}

type EncryptRequest struct {
	KeyID     string `json:"key_id"`
	Plaintext string `json:"plaintext"` // base64 encoded
}

type EncryptResponse struct {
	// KeyID      string `json:"key_id"`
	Ciphertext string `json:"ciphertext"` // base64 encoded [nonce || ciphertext || tag]
}

type DecryptRequest struct {
	KeyID      string `json:"key_id"`
	Ciphertext string `json:"ciphertext"` // base64 encoded
}

type DecryptResponse struct {
	Plaintext string `json:"plaintext"` // base64 encoded
}

type KeyStore struct {
	mu   sync.RWMutex
	keys map[string][]byte
}

func NewKeyStore() *KeyStore {
	// return &KeyStore{keys: make(map[keyUUID]KeyRecord)}
	return &KeyStore{keys: make(map[string][]byte)}
}

type KMSService struct {
	Store  *KeyStore
	Logger *slog.Logger
}

var keyStore *KeyStore

func SetupKeyStore() {
	keyStore = NewKeyStore()
}

func (c *KeyStore) SaveKey(ctx context.Context, keyID string, key []byte) error {

	c.mu.Lock()
	c.keys[keyID] = key
	c.mu.Unlock()

	return nil
}

func (c *KeyStore) GetKey(ctx context.Context, keyID string) ([]byte, error) {

	c.mu.RLock()
	if key := c.keys[keyID]; key != nil {
		return key, nil
	}
	c.mu.RUnlock()

	return nil, errors.New("key not found")
}

func (c *KeyStore) ListKeys(ctx context.Context) ([]string, error) {

	var keys []string

	c.mu.RLock()
	for k := range c.keys {
		keys = append(keys, k)
	}
	c.mu.RUnlock()

	return keys, nil
}

type KeyStoreI interface {
	SaveKey(ctx context.Context, keyID string, key []byte) error
	GetKey(ctx context.Context, keyID string) ([]byte, error)
	ListKeys(ctx context.Context) ([]string, error)
}
