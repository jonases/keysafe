package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"time"

	handlers "github.com/jonases/keysafe/internal/handlers"
	"github.com/jonases/keysafe/internal/store"
)

func main() {
	// set timezone to UTC for logging
	time.Local = time.UTC
	// set up slog JSON logging
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	// sets up the key store
	store.SetupKeyStore()

	// configures HTTP server with handlers and allowed methods
	mux := http.NewServeMux()
	mux.HandleFunc("POST /keys", handlers.CreateKey)
	mux.HandleFunc("GET /keys", handlers.ListKeys)
	mux.HandleFunc("POST /encrypt", handlers.Encrypt)
	mux.HandleFunc("POST /decrypt", handlers.Decrypt)

	// setting specific timeouts as the defaults are zero.
	// this helps in time-boxing operations and kills slow transactions
	srv := http.Server{
		Addr:              ":8080",
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		Handler:           mux,
	}

	// graceful shutdown logic
	idleConnsClosed := make(chan struct{})
	go func() {
		sigint := make(chan os.Signal, 1)
		signal.Notify(sigint, os.Interrupt)
		<-sigint

		slog.Info("received an interrupt signal, starting graceful shutdown")

		// We received an interrupt signal, shut down.
		if err := srv.Shutdown(context.Background()); err != nil {
			// Error from closing listeners, or context timeout:
			slog.Error("HTTP server Shutdown", "error", err)
		}
		close(idleConnsClosed)
	}()

	slog.Info("Starting KeySafe Service...")
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		// Error starting or closing listener:
		slog.Error("HTTP server ListenAndServe", "error", err)
		os.Exit(1)
	}

	<-idleConnsClosed
}
