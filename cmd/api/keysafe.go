package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"time"

	handlers "github.com/jonases/keysafe/internal/handlers"
)

var KeyStore *handlers.KeyStore

func main() {
	time.Local = time.UTC
	// log.SetFlags(log.LstdFlags | log.Lmicroseconds | log.Lshortfile)
	// logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	// slogOpts := &slog.HandlerOptions{
	// 	ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
	// 		if a.Key == "time" {
	// 			a.Value = slog.AnyValue(time.Now().UTC())
	// 		}
	// 		return a
	// 	},
	// }

	// slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, slogOpts)))
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))

	handlers.SetupKeyStore()

	mux := http.NewServeMux()
	mux.HandleFunc("POST /keys", handlers.CreateKey)
	mux.HandleFunc("GET /keys", handlers.ListKeys)
	mux.HandleFunc("POST /encrypt", handlers.Encrypt)
	mux.HandleFunc("POST /decrypt", handlers.Decrypt)

	// setting specific timeouts as the defaults are zero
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

	slog.Info("Starting Server...")
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		// Error starting or closing listener:
		slog.Error("HTTP server ListenAndServe", "error", err)
		os.Exit(1)
	}

	<-idleConnsClosed
}
