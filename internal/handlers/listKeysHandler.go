package handlers

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/jonases/keysafe/internal/helpers"
	"github.com/jonases/keysafe/internal/store"
)

type ListKeysResponse struct {
	KeyIDs []string `json:"keys"`
}

// ListKeys returns all keys in store
func ListKeys(w http.ResponseWriter, r *http.Request) {
	// ensure a slow connection gets closed. timeout should be set based on real performance data
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	logger := slog.With("op", r.Method+" "+r.URL.Path)

	keys, err := store.KeyStoreConnector.ListKeys(ctx)
	if err != nil {
		logger.ErrorContext(ctx, "failed to list keys", "error", err.Error(), "status", "failure")
		helpers.HttpResponse(ctx, w, http.StatusInternalServerError, &helpers.ErrResponse{Msg: "internal server error, please try again"}, logger)
		return
	}

	helpers.HttpResponse(ctx, w, http.StatusOK, &ListKeysResponse{KeyIDs: keys}, logger)
	logger.InfoContext(ctx, "listed keys successfully", "status", "success")
}
