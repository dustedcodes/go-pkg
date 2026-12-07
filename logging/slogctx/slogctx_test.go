package slogctx

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

func TestWithAndGetLogger(t *testing.T) {
	// Nil context returns slog.Default().
	if got := GetLogger(nil); got != slog.Default() { //nolint:staticcheck // intentionally testing nil context fallback
		t.Error("expected slog.Default() for nil context")
	}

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

	// WithLogger on nil context succeeds without panicking.
	ctxFromNil := WithLogger(nil, custom) //nolint:staticcheck // intentionally testing nil context handling
	if got := GetLogger(ctxFromNil); got != custom {
		t.Error("expected custom logger when created from nil context")
	}
}

func TestWithAttrs(t *testing.T) {
	var buf bytes.Buffer
	base := slog.New(slog.NewTextHandler(&buf, nil))

	ctx := WithLogger(context.Background(), base)
	ctx = With(ctx, slog.String("user.id", "u_42"))

	// Empty With is a no-op.
	sameCtx := With(ctx)
	if sameCtx != ctx {
		t.Error("expected With with no args to return ctx unchanged")
	}

	GetLogger(ctx).InfoContext(ctx, "authenticated")
	out := buf.String()
	if !strings.Contains(out, "user.id=u_42") {
		t.Errorf("expected user.id=u_42 in output %q", out)
	}
}
