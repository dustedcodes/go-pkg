package slogctx

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

// newTextLogger returns a debug-level text logger writing to a new buffer.
func newTextLogger(t *testing.T) (*slog.Logger, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})), &buf
}

// recordingHandler records the contexts and records it is asked to handle.
type recordingHandler struct {
	minLevel slog.Level
	ctxs     []context.Context
	records  []slog.Record
}

func (h *recordingHandler) Enabled(_ context.Context, l slog.Level) bool { return l >= h.minLevel }

func (h *recordingHandler) Handle(ctx context.Context, r slog.Record) error {
	h.ctxs = append(h.ctxs, ctx)
	h.records = append(h.records, r)
	return nil
}

func (h *recordingHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *recordingHandler) WithGroup(string) slog.Handler      { return h }

func TestFromContext(t *testing.T) {
	custom := slog.New(slog.DiscardHandler)
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want *slog.Logger
	}{
		{"nil context", nil, slog.Default()},
		{"no logger", context.Background(), slog.Default()},
		{"nil logger", WithLogger(context.Background(), nil), slog.Default()},
		{"stored logger", WithLogger(context.Background(), custom), custom},
		{"nil context with logger", WithLogger(nil, custom), custom}, //nolint:staticcheck // testing nil context
		{"reset to default", WithLogger(WithLogger(context.Background(), custom), nil), slog.Default()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := FromContext(tc.ctx); got != tc.want {
				t.Errorf("FromContext() = %p, want %p", got, tc.want)
			}
		})
	}
}

func TestWith(t *testing.T) {
	logger, buf := newTextLogger(t)
	ctx := With(WithLogger(context.Background(), logger), "user.id", "u_42", slog.Int("attempt", 2))

	FromContext(ctx).InfoContext(ctx, "authenticated")
	for _, want := range []string{"user.id=u_42", "attempt=2"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("output %q missing %q", buf.String(), want)
		}
	}
}

func TestWithAttrs(t *testing.T) {
	logger, buf := newTextLogger(t)
	ctx := WithAttrs(WithLogger(context.Background(), logger), slog.String("tenant", "acme"))

	Info(ctx, "hello")
	if !strings.Contains(buf.String(), "tenant=acme") {
		t.Errorf("output %q missing tenant=acme", buf.String())
	}
}

func TestWithGroup(t *testing.T) {
	logger, buf := newTextLogger(t)
	ctx := WithGroup(WithLogger(context.Background(), logger), "db")

	Info(ctx, "query", "rows", 5)
	if !strings.Contains(buf.String(), "db.rows=5") {
		t.Errorf("output %q missing db.rows=5", buf.String())
	}
}

func TestDerivedContextsReturnCtxUnchangedWhenEmpty(t *testing.T) {
	ctx := WithLogger(context.Background(), slog.New(slog.DiscardHandler))
	for name, got := range map[string]context.Context{
		"With":      With(ctx),
		"WithAttrs": WithAttrs(ctx),
		"WithGroup": WithGroup(ctx, ""),
	} {
		if got != ctx {
			t.Errorf("%s with no attributes/name returned a new context", name)
		}
	}
}

func TestDerivedContextsDoNotAffectParent(t *testing.T) {
	logger, buf := newTextLogger(t)
	parent := WithLogger(context.Background(), logger)
	_ = With(parent, "child", "with")
	_ = WithAttrs(parent, slog.String("child", "attrs"))
	_ = WithGroup(parent, "childgroup")

	Info(parent, "from-parent", "k", "v")
	if out := buf.String(); strings.Contains(out, "child") || !strings.Contains(out, " k=v") {
		t.Fatalf("parent logger was modified by derived contexts: %q", out)
	}
}

func TestNilContext(t *testing.T) {
	logger, buf := newTextLogger(t)
	restore := slog.Default()
	slog.SetDefault(logger)
	t.Cleanup(func() { slog.SetDefault(restore) })

	//nolint:staticcheck // These calls intentionally pass a nil context.
	for name, fn := range map[string]func(){
		"With":      func() { Info(With(nil, "k", "with"), "with") },
		"WithAttrs": func() { Info(WithAttrs(nil, slog.String("k", "attrs")), "attrs") },
		"WithGroup": func() { Info(WithGroup(nil, "grp"), "group", "k", "group") },
		"Empty":     func() { Info(With(nil), "empty") },
		"Debug":     func() { Debug(nil, "debug") },
		"Info":      func() { Info(nil, "info") },
		"Warn":      func() { Warn(nil, "warn") },
		"Error":     func() { Error(nil, "error") },
		"Log":       func() { Log(nil, slog.LevelInfo, "log") },
		"LogAttrs":  func() { LogAttrs(nil, slog.LevelInfo, "logattrs") },
	} {
		t.Run(name, func(t *testing.T) {
			buf.Reset()
			fn()
			if buf.Len() == 0 {
				t.Fatalf("%s with nil context produced no output via slog.Default()", name)
			}
		})
	}
}

func TestLogHelpersLevels(t *testing.T) {
	h := &recordingHandler{minLevel: slog.LevelDebug - 4}
	ctx := WithLogger(context.Background(), slog.New(h))

	Debug(ctx, "debug", "n", 1)
	Info(ctx, "info", "n", 2)
	Warn(ctx, "warn", "n", 3)
	Error(ctx, "error", "n", 4)
	Log(ctx, slog.LevelDebug-4, "trace", "n", 5)
	LogAttrs(ctx, slog.LevelWarn+2, "attrs", slog.Int("n", 6))

	want := []struct {
		level slog.Level
		msg   string
	}{
		{slog.LevelDebug, "debug"},
		{slog.LevelInfo, "info"},
		{slog.LevelWarn, "warn"},
		{slog.LevelError, "error"},
		{slog.LevelDebug - 4, "trace"},
		{slog.LevelWarn + 2, "attrs"},
	}
	if len(h.records) != len(want) {
		t.Fatalf("handled %d records, want %d", len(h.records), len(want))
	}
	for i, w := range want {
		r := h.records[i]
		var n int64
		r.Attrs(func(a slog.Attr) bool { n = a.Value.Int64(); return false })
		if r.Level != w.level || r.Message != w.msg || n != int64(i+1) {
			t.Errorf("record %d = (%v, %q, n=%d), want (%v, %q, n=%d)", i, r.Level, r.Message, n, w.level, w.msg, i+1)
		}
	}
}

func TestLogHelpersSkipDisabledLevels(t *testing.T) {
	h := &recordingHandler{minLevel: slog.LevelWarn}
	ctx := WithLogger(context.Background(), slog.New(h))

	Debug(ctx, "debug")
	Info(ctx, "info")
	Log(ctx, slog.LevelInfo, "log")
	LogAttrs(ctx, slog.LevelDebug, "logattrs")
	if len(h.records) != 0 {
		t.Fatalf("disabled levels reached the handler: %d records", len(h.records))
	}

	Warn(ctx, "warn")
	if len(h.records) != 1 {
		t.Fatalf("enabled level handled %d records, want 1", len(h.records))
	}
}

func TestLogHelpersForwardContext(t *testing.T) {
	type key struct{}
	h := &recordingHandler{minLevel: slog.LevelDebug}
	ctx := context.WithValue(WithLogger(context.Background(), slog.New(h)), key{}, "trace-123")

	Debug(ctx, "m")
	Info(ctx, "m")
	Warn(ctx, "m")
	Error(ctx, "m")
	Log(ctx, slog.LevelInfo, "m")
	LogAttrs(ctx, slog.LevelInfo, "m")

	if len(h.ctxs) != 6 {
		t.Fatalf("handled %d records, want 6", len(h.ctxs))
	}
	for i, got := range h.ctxs {
		if got.Value(key{}) != "trace-123" {
			t.Errorf("record %d: handler did not receive the caller's context", i)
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
	base := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{AddSource: true, Level: slog.LevelDebug}))
	ctx := WithLogger(context.Background(), base)

	Debug(ctx, "from-debug")
	Info(ctx, "from-info")
	Warn(ctx, "from-warn")
	Error(ctx, "from-error")
	Log(ctx, slog.LevelInfo, "from-log")
	LogAttrs(ctx, slog.LevelInfo, "from-logattrs")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 log lines, got %d: %q", len(lines), buf.String())
	}
	for _, line := range lines {
		if !strings.Contains(line, "slogctx_test.go") || strings.Contains(line, "slogctx.go") {
			t.Errorf("source must point to slogctx_test.go, not the slogctx.go wrapper: %q", line)
		}
	}
}
