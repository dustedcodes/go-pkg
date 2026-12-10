package slogctx

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

func TestWithLoggerAndFromContext(t *testing.T) {
	// Nil context returns slog.Default().
	if got := FromContext(nil); got != slog.Default() { //nolint:staticcheck // intentionally testing nil context fallback
		t.Error("expected slog.Default() for nil context")
	}

	// Missing logger returns slog.Default().
	if got := FromContext(context.Background()); got != slog.Default() {
		t.Error("expected slog.Default() for empty context")
	}

	// Nil stored logger must still fall back to slog.Default().
	ctxWithNil := WithLogger(context.Background(), nil)
	if got := FromContext(ctxWithNil); got != slog.Default() {
		t.Error("expected slog.Default() when nil logger was stored")
	}

	// Valid logger is retrieved intact.
	custom := slog.New(slog.DiscardHandler)
	ctx := WithLogger(context.Background(), custom)
	if got := FromContext(ctx); got != custom {
		t.Error("expected custom logger from context")
	}

	// WithLogger on nil context succeeds without panicking.
	ctxFromNil := WithLogger(nil, custom) //nolint:staticcheck // intentionally testing nil context handling
	if got := FromContext(ctxFromNil); got != custom {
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

	FromContext(ctx).InfoContext(ctx, "authenticated")
	out := buf.String()
	if !strings.Contains(out, "user.id=u_42") {
		t.Errorf("expected user.id=u_42 in output %q", out)
	}
}

func TestContextLoggingAndGroupHelpers(t *testing.T) {
	var buf bytes.Buffer
	base := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	ctx := WithLogger(context.Background(), base)
	ctx = WithAttrs(ctx, slog.String("tenant", "acme"))
	ctx = WithGroup(ctx, "db")

	Debug(ctx, "debug-msg", "q", 1)
	Info(ctx, "info-msg", "q", 2)
	Warn(ctx, "warn-msg", "q", 3)
	Error(ctx, "err-msg", "q", 4)
	LogAttrs(ctx, slog.LevelInfo, "attrs-msg", slog.Int("rows", 5))
	Log(ctx, slog.LevelWarn+2, "log-msg", "q", 6)

	out := buf.String()
	for _, want := range []string{
		"tenant=acme",
		"msg=debug-msg",
		"db.q=1",
		"msg=info-msg",
		"msg=warn-msg",
		"msg=err-msg",
		"msg=attrs-msg",
		"db.rows=5",
		"level=WARN+2 msg=log-msg",
		"db.q=6",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected %q in %q", want, out)
		}
	}
}

type mutatingAttrHandler struct {
	retained []slog.Attr
}

func (h *mutatingAttrHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h *mutatingAttrHandler) Handle(context.Context, slog.Record) error {
	return nil
}

func (h *mutatingAttrHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	attrs[0] = slog.String("mutated", "by-handler")
	return &mutatingAttrHandler{retained: attrs}
}

func (h *mutatingAttrHandler) WithGroup(string) slog.Handler { return h }

func TestWithAttrsClonesCallerSlice(t *testing.T) {
	callerAttrs := []slog.Attr{slog.String("k", "orig")}
	ctx := WithLogger(context.Background(), slog.New(&mutatingAttrHandler{}))
	ctx = WithAttrs(ctx, callerAttrs...)

	if callerAttrs[0].Key != "k" || callerAttrs[0].Value.String() != "orig" {
		t.Fatalf("caller attrs slice was mutated by handler: %+v", callerAttrs[0])
	}

	// Mutating callerAttrs afterwards must not affect the handler's retained slice.
	callerAttrs[0] = slog.String("k", "after")
	mh, ok := FromContext(ctx).Handler().(*mutatingAttrHandler)
	if !ok {
		t.Fatal("expected *mutatingAttrHandler")
	}
	if mh.retained[0].Key != "mutated" {
		t.Fatalf("handler's retained slice was affected by caller mutation: %+v", mh.retained[0])
	}
}

func TestAddSourceReportsCallerNotSlogctx(t *testing.T) {
	var buf bytes.Buffer
	base := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{AddSource: true}))
	ctx := WithLogger(context.Background(), base)

	Info(ctx, "from-info")
	LogAttrs(ctx, slog.LevelInfo, "from-logattrs")
	Log(ctx, slog.LevelInfo, "from-log")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 log lines, got %d: %q", len(lines), buf.String())
	}
	for _, line := range lines {
		if !strings.Contains(line, "slogctx_test.go") {
			t.Errorf("expected source to point to slogctx_test.go, got %q", line)
		}
		if strings.Contains(line, "slogctx.go") {
			t.Errorf("source must not point to slogctx.go wrapper: %q", line)
		}
	}
}
