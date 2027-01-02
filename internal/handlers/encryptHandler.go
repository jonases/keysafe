package handlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"

	"github.com/jonases/keysafe/internal/crypto"
	"github.com/jonases/keysafe/internal/helpers"
	"github.com/jonases/keysafe/internal/store"
)

type EncryptRequest struct {
	KeyID     string `json:"key_id"`
	Plaintext string `json:"plaintext"` // base64 encoded
}

type EncryptResponse struct {
	Ciphertext string `json:"ciphertext"` // base64 encoded
}

// Encrypt encrypts a payload with an existing given key
func Encrypt(w http.ResponseWriter, r *http.Request) {
	// ensure a slow connection gets closed. timeout should be set based on real performance data
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	logger := slog.With("op", r.Method+" "+r.URL.Path)

	var req EncryptRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		logger.ErrorContext(ctx, "failed decoding json body", "error", err.Error(), "keyID", req.KeyID, "status", "failure")
		helpers.HttpResponse(ctx, w, http.StatusBadRequest, &helpers.ErrResponse{Msg: "invalid request body"}, logger)
		return
	}

	logger = logger.With("keyID", req.KeyID)

	key, err := store.KeyStoreConnector.GetKey(ctx, req.KeyID)
	if err != nil {
		logger.ErrorContext(ctx, "failed to get key from cache", "error", err.Error(), "status", "failure")
		helpers.HttpResponse(ctx, w, http.StatusNotFound, &helpers.ErrResponse{Msg: "failed to find key"}, logger)
		return
	}

	plaintext := make([]byte, base64.StdEncoding.DecodedLen(len(req.Plaintext)))
	n, err := base64.StdEncoding.Decode(plaintext, []byte(req.Plaintext))
	if err != nil {
		logger.ErrorContext(ctx, "failed decoding base64", "error", err.Error(), "status", "failure")
		helpers.HttpResponse(ctx, w, http.StatusBadRequest, &helpers.ErrResponse{Msg: "failed decoding plaintext, ensure it is base64 encoded"}, logger)
		return
	}
	plaintext = plaintext[:n]

	ciphertext, err := crypto.Encrypt(key, plaintext)
	if err != nil {
		logger.ErrorContext(ctx, "failed encrypting plaintext", "error", err.Error(), "status", "failure")
		helpers.HttpResponse(ctx, w, http.StatusInternalServerError, &helpers.ErrResponse{Msg: "failed encrypting plaintext"}, logger)
		return
	}

	ciphertextBase64 := make([]byte, base64.StdEncoding.EncodedLen(len(ciphertext)))
	base64.StdEncoding.Encode(ciphertextBase64, ciphertext)

	helpers.HttpResponse(ctx, w, http.StatusOK, &EncryptResponse{Ciphertext: string(ciphertextBase64)}, logger)
	logger.InfoContext(ctx, "encrypted successfully", "status", "success")
}
