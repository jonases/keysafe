package handlers

import (
	"context"
	"crypto/rand"
	"log/slog"
	"net/http"
	"time"
	"uuid"

	"github.com/jonases/keysafe/internal/helpers"
	"github.com/jonases/keysafe/internal/store"
)

type newKey struct {
	KeyID string `json:"key_id,omitempty"`
	Key   string `json:"key,omitempty"`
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
	store.KeyStoreConnector.SaveKey(ctx, id, key)

	helpers.HttpResponse(ctx, w, http.StatusOK, &newKey{KeyID: id}, logger)
	logger.InfoContext(ctx, "created key successfully", "keyID", id, "status", "success")
}
