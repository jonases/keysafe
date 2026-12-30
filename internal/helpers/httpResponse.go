package helpers

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
)

type ErrResponse struct {
	Msg string `json:"msg"`
}

// HttpResponse standard HTTP reponse used by every handler
func HttpResponse(ctx context.Context, w http.ResponseWriter, status int, data any, logger *slog.Logger) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		logger.ErrorContext(ctx, "failed to encode response", "error", err, "status", "failure")
	}
}
