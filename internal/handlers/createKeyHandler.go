package handlers

import (
	"context"
	"log/slog"
	"net/http"
	"time"
	"uuid"

	"github.com/jonases/keysafe/internal/crypto"
	"github.com/jonases/keysafe/internal/helpers"
	"github.com/jonases/keysafe/internal/store"
)

type newKey struct {
	KeyID string `json:"key_id"`
}

// CreateKey generates a new AES-256 Key, stores it and returns its id back
func CreateKey(w http.ResponseWriter, r *http.Request) {
	// ensure a slow connection gets closed. timeout should be set based on real performance data
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	logger := slog.With("op", r.Method+" "+r.URL.Path)

	// new AES-256 Key
	key, err := crypto.GenerateKey()
	if err != nil {
		logger.ErrorContext(ctx, "failed to generate random key", "error", err, "status", "failure")
		helpers.HttpResponse(ctx, w, http.StatusInternalServerError, &helpers.ErrResponse{Msg: "failed to generate random key"}, logger)
		return
	}

	// add to store
	id := uuid.New().String()
	err = store.KeyStoreConnector.SaveKey(ctx, id, key)
	if err != nil {
		logger.ErrorContext(ctx, "failed to save key to the key store", "error", err, "status", "failure")
		helpers.HttpResponse(ctx, w, http.StatusInternalServerError, &helpers.ErrResponse{Msg: "internal error, please try again"}, logger)
		return
	}

	helpers.HttpResponse(ctx, w, http.StatusOK, &newKey{KeyID: id}, logger)
	logger.InfoContext(ctx, "created key successfully", "keyID", id, "status", "success")
}
