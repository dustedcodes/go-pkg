package slogctx

import (
	"context"
	"log/slog"
	"testing"
)

func TestWithAndGetLogger(t *testing.T) {
	// Missing logger returns slog.Default().
	if got := GetLogger(context.Background()); got != slog.Default() {
		t.Error("expected slog.Default() for empty context")
	}

	// Nil stored logger must still fall back to slog.Default().
	ctxWithNil := WithLogger(context.Background(), nil)
	if got := GetLogger(ctxWithNil); got != slog.Default() {
		t.Error("expected slog.Default() when nil logger was stored")
	}

	// Valid logger is retrieved intact.
	custom := slog.New(slog.DiscardHandler)
	ctx := WithLogger(context.Background(), custom)
	if got := GetLogger(ctx); got != custom {
		t.Error("expected custom logger from context")
	}
}
