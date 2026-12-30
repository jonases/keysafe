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

type DecryptRequest struct {
	KeyID      string `json:"key_id"`
	Ciphertext string `json:"ciphertext"` // base64 encoded
}

type DecryptResponse struct {
	Plaintext string `json:"plaintext"` // base64 encoded
}

// Decrypt decrypts a cipher with the given key id and returns its contents in base64 format
func Decrypt(w http.ResponseWriter, r *http.Request) {
	// ensure a slow connection gets closed. timeout should be set based on real performance data
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	// always logs the operation
	logger := slog.With("op", r.Method+" "+r.URL.Path)

	// decodes request
	var req DecryptRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		logger.ErrorContext(ctx, "failed decoding json body", "error", err.Error(), "keyID", req.KeyID, "status", "failure")
		helpers.HttpResponse(ctx, w, http.StatusBadRequest, &helpers.ErrResponse{Msg: "invalid request body"}, logger)
		return
	}

	// alwasy logs key id
	logger = logger.With("keyID", req.KeyID)

	// get from key store
	key, err := store.KeyStoreConnector.GetKey(ctx, req.KeyID)
	if err != nil {
		logger.ErrorContext(ctx, "failed to get key from cache", "error", err.Error(), "status", "failure")
		helpers.HttpResponse(ctx, w, http.StatusNotFound, &helpers.ErrResponse{Msg: "failed to find key"}, logger)
		return
	}

	// decodes ciphertext from base64
	ciphertext := make([]byte, base64.StdEncoding.DecodedLen(len(req.Ciphertext)))
	n, err := base64.StdEncoding.Decode(ciphertext, []byte(req.Ciphertext))
	if err != nil {
		logger.ErrorContext(ctx, "failed decoding base64", "error", err.Error(), "status", "failure")
		helpers.HttpResponse(ctx, w, http.StatusBadRequest, &helpers.ErrResponse{Msg: "failed decoding plaintext, ensure it is base64 encoded"}, logger)
		return
	}
	ciphertext = ciphertext[:n]

	// gets plaintext
	plaintext, err := crypto.Decrypt(key, ciphertext)
	if err != nil {
		logger.ErrorContext(ctx, "failed decrypting ciphertext", "error", err.Error(), "status", "failure")
		helpers.HttpResponse(ctx, w, http.StatusBadRequest, &helpers.ErrResponse{Msg: "failed decrypting ciphertext"}, logger)
		return
	}

	// base64 plaintext to be returned in response
	plaintextBase64 := make([]byte, base64.StdEncoding.EncodedLen(len(plaintext)))
	base64.StdEncoding.Encode(plaintextBase64, plaintext)

	helpers.HttpResponse(ctx, w, http.StatusOK, &DecryptResponse{Plaintext: string(plaintextBase64)}, logger)
	logger.InfoContext(ctx, "decrypted successfully", "status", "success")
}
