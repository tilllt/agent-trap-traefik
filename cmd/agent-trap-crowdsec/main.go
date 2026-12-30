// Command agent-trap-crowdsec receives agent-trap webhook alert deliveries and
// creates CrowdSec decisions for classified AI-agent sessions.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/tilllt/agent-trap-traefik/internal/crowdsecbridge"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	cfg, err := crowdsecbridge.FromEnv(os.Getenv)
	if err != nil {
		logger.Error("agent-trap-crowdsec: configuration error", "error", err)
		os.Exit(2)
	}
	bridge, err := crowdsecbridge.New(cfg, logger)
	if err != nil {
		logger.Error("agent-trap-crowdsec: init error", "error", err)
		os.Exit(2)
	}

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           bridge.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("agent-trap-crowdsec: server error", "error", err)
			os.Exit(1)
		}
	}()
	logger.Info("agent-trap CrowdSec bridge listening",
		"addr", cfg.ListenAddr,
		"lapi", cfg.LAPIURL,
		"categories", cfg.Categories,
		"decisionType", cfg.DecisionType,
		"duration", cfg.DecisionDuration,
		"dedupe", cfg.DedupeWindow.String(),
		"dryRun", cfg.DryRun,
		"signedWebhook", cfg.WebhookSecret != "",
	)
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}
