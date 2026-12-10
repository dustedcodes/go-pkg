package logfmt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/slogtest"
	"time"

	"go.opentelemetry.io/otel/trace"
)

func TestParseLevel(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    slog.Level
		wantErr error
	}{
		{name: "debug lower", input: "debug", want: slog.LevelDebug},
		{name: "debug upper", input: "DEBUG", want: slog.LevelDebug},
		{name: "info", input: "INFO", want: slog.LevelInfo},
		{name: "warn", input: "warn", want: slog.LevelWarn},
		{name: "warning alias", input: "WARNING", want: slog.LevelWarn},
		{name: "warning mixed", input: "  Warning  ", want: slog.LevelWarn},
		{name: "warning offset plus", input: "WARNING+1", want: slog.LevelWarn + 1},
		{name: "warning offset minus", input: "warning-2", want: slog.LevelWarn - 2},
		{name: "error", input: "error", want: slog.LevelError},
		{name: "slog offset plus", input: "INFO+2", want: slog.Level(2)},
		{name: "slog offset minus", input: "ERROR-1", want: slog.Level(7)},
		{name: "integer negative", input: "-4", want: slog.LevelDebug},
		{name: "integer positive", input: "10", want: slog.Level(10)},
		{name: "empty", input: "", wantErr: ErrEmptyLevel},
		{name: "whitespace only", input: "   ", wantErr: ErrEmptyLevel},
		{name: "invalid", input: "SECRET_VERBOSE", wantErr: ErrInvalidLevel},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseLevel(tt.input)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ParseLevel(%q) error = %v, want %v", tt.input, err, tt.wantErr)
			}
			if tt.wantErr != nil {
				if trimmed := strings.TrimSpace(tt.input); trimmed != "" && strings.Contains(err.Error(), trimmed) {
					t.Errorf("ParseLevel(%q) echoed raw input in error: %v", tt.input, err)
				}
				return
			}
			if got != tt.want {
				t.Errorf("ParseLevel(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestParseLevelOrDefault(t *testing.T) {
	if got := ParseLevelOrDefault("debug", slog.LevelInfo); got != slog.LevelDebug {
		t.Errorf("got %v, want DEBUG", got)
	}
	if got := ParseLevelOrDefault("invalid", slog.LevelWarn); got != slog.LevelWarn {
		t.Errorf("got %v, want WARN", got)
	}
	if got := ParseLevelOrDefault("", slog.LevelError); got != slog.LevelError {
		t.Errorf("got %v, want ERROR", got)
	}
}

func TestNewHandlerNilOptionsDefaults(t *testing.T) {
	h := NewHandler(Options{})
	if h == nil {
		t.Fatal("expected non-nil handler")
	}
	if h.Enabled(context.Background(), slog.LevelDebug) {
		t.Error("expected DEBUG to be disabled by default")
	}
	if !h.Enabled(context.Background(), slog.LevelInfo) {
		t.Error("expected INFO to be enabled by default")
	}
}

func TestLogfmtProductionOutput(t *testing.T) {
	var buf bytes.Buffer
	h := NewHandler(Options{
		Writer:         &buf,
		Level:          slog.LevelDebug,
		ServiceName:    "orders-api",
		ServiceVersion: "1.2.3",
	})

	// Emit a record with a non-UTC timestamp to verify UTC RFC3339Nano normalization.
	loc := time.FixedZone("UTC+2", 2*3600)
	ts := time.Date(2026, 12, 7, 18, 14, 59, 123456789, loc)
	rec := slog.NewRecord(ts, slog.LevelInfo, "order created", 0)
	rec.AddAttrs(slog.String("order.id", "ord_123"))

	if err := h.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle failed: %v", err)
	}

	line := strings.TrimSpace(buf.String())
	for _, want := range []string{
		"time=2026-12-07T16:14:59.123456789Z",
		"level=INFO",
		`msg="order created"`,
		"service.name=orders-api",
		"service.version=1.2.3",
		"order.id=ord_123",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("log line %q missing %q", line, want)
		}
	}
	if strings.Contains(line, "\033[") {
		t.Errorf("production logfmt output must not contain ANSI escape codes: %q", line)
	}
}

func TestTraceExtractionAndDeduplication(t *testing.T) {
	traceID, err := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	if err != nil {
		t.Fatalf("TraceIDFromHex: %v", err)
	}
	spanID, err := trace.SpanIDFromHex("00f067aa0ba902b7")
	if err != nil {
		t.Fatalf("SpanIDFromHex: %v", err)
	}
	spanCtx := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
	})
	ctx := trace.ContextWithSpanContext(context.Background(), spanCtx)

	t.Run("extracts trace_id and span_id automatically", func(t *testing.T) {
		var buf bytes.Buffer
		logger := NewLogger(Options{Writer: &buf})
		logger.InfoContext(ctx, "hello")

		out := buf.String()
		if !strings.Contains(out, "trace_id=4bf92f3577b34da6a3ce929d0e0e4736") {
			t.Errorf("expected trace_id in %q", out)
		}
		if !strings.Contains(out, "span_id=00f067aa0ba902b7") {
			t.Errorf("expected span_id in %q", out)
		}
	})

	t.Run("disable trace skips extraction", func(t *testing.T) {
		var buf bytes.Buffer
		logger := NewLogger(Options{Writer: &buf, DisableTrace: true})
		logger.InfoContext(ctx, "hello")

		out := buf.String()
		if strings.Contains(out, "trace_id=") || strings.Contains(out, "span_id=") {
			t.Errorf("expected no trace attributes when DisableTrace=true, got %q", out)
		}
	})

	t.Run("does not duplicate trace_id attached via WithAttrs", func(t *testing.T) {
		var buf bytes.Buffer
		logger := NewLogger(Options{Writer: &buf}).With(
			slog.String("trace_id", traceID.String()),
			slog.String("span_id", spanID.String()),
		)
		logger.InfoContext(ctx, "hello")

		out := buf.String()
		if count := strings.Count(out, "trace_id="); count != 1 {
			t.Errorf("expected exactly 1 trace_id, got %d in %q", count, out)
		}
		if count := strings.Count(out, "span_id="); count != 1 {
			t.Errorf("expected exactly 1 span_id, got %d in %q", count, out)
		}
	})

	t.Run("does not duplicate trace_id passed directly on record", func(t *testing.T) {
		var buf bytes.Buffer
		logger := NewLogger(Options{Writer: &buf})
		logger.InfoContext(ctx, "hello", slog.String("trace_id", "custom"))

		out := buf.String()
		if count := strings.Count(out, "trace_id="); count != 1 {
			t.Errorf("expected exactly 1 trace_id, got %d in %q", count, out)
		}
	})
}

func TestColorMode(t *testing.T) {
	var buf bytes.Buffer
	h := NewHandler(Options{
		Writer:      &buf,
		Level:       slog.LevelDebug,
		ServiceName: "demo",
		Color:       true,
	})

	logger := slog.New(h).WithGroup("http").With(slog.String("method", "GET"))
	logger.WarnContext(context.Background(), "slow request", slog.Int("status", 200))

	out := buf.String()
	if !strings.Contains(out, "\033[") {
		t.Errorf("expected ANSI escape sequences in color mode: %q", out)
	}
	for _, want := range []string{"WARN", "slow request", "service.name=demo", "http.method=GET", "http.status=200"} {
		if !strings.Contains(out, want) {
			t.Errorf("color output %q missing %q", out, want)
		}
	}
	if strings.Contains(out, "time=") || strings.Contains(out, "level=") || strings.Contains(out, "msg=") {
		t.Errorf("color output should not duplicate raw default keys: %q", out)
	}
}

func TestColorModeReplaceAttrAndZeroTime(t *testing.T) {
	var buf bytes.Buffer
	h := NewHandler(Options{
		Writer: &buf,
		Color:  true,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == "secret" {
				return slog.String("secret", "[REDACTED]")
			}
			return a
		},
	})

	rec := slog.NewRecord(time.Time{}, slog.LevelError, "boom", 0)
	rec.AddAttrs(slog.String("secret", "top-secret"))
	if err := h.Handle(context.Background(), rec); err != nil {
		t.Fatalf("Handle failed: %v", err)
	}

	out := buf.String()
	if strings.Contains(out, "top-secret") {
		t.Errorf("secret should have been redacted: %q", out)
	}
	if !strings.Contains(out, "secret=[REDACTED]") {
		t.Errorf("expected redacted secret in %q", out)
	}
}

func TestConcurrentWrites(t *testing.T) {
	for _, color := range []bool{false, true} {
		name := "plain"
		if color {
			name = "color"
		}
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := NewLogger(Options{
				Writer: &buf,
				Level:  slog.LevelDebug,
				Color:  color,
			})

			var wg sync.WaitGroup
			for i := range 16 {
				wg.Go(func() {
					child := logger.With(slog.Int("worker", i))
					for j := range 25 {
						child.InfoContext(context.Background(), "work", slog.Int("iter", j))
					}
				})
			}
			wg.Wait()

			lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
			if len(lines) != 16*25 {
				t.Errorf("got %d lines, want %d", len(lines), 16*25)
			}
		})
	}
}

func TestSlogtestCompliance(t *testing.T) {
	var buf bytes.Buffer
	h := NewHandler(Options{
		Writer: &buf,
		Level:  slog.LevelDebug,
	})

	results := func() []map[string]any {
		var out []map[string]any
		for line := range strings.SplitSeq(strings.TrimSpace(buf.String()), "\n") {
			if line == "" {
				continue
			}
			out = append(out, parseLogfmtLine(t, line))
		}
		return out
	}

	if err := slogtest.TestHandler(h, results); err != nil {
		t.Fatalf("slogtest.TestHandler failed: %v", err)
	}
}

func parseLogfmtLine(t *testing.T, line string) map[string]any {
	t.Helper()
	m := make(map[string]any)
	i := 0
	for i < len(line) {
		for i < len(line) && line[i] == ' ' {
			i++
		}
		if i >= len(line) {
			break
		}
		keyStart := i
		for i < len(line) && line[i] != '=' {
			i++
		}
		key := line[keyStart:i]
		if i >= len(line) {
			break
		}
		i++ // skip '='

		var val string
		if i < len(line) && line[i] == '"' {
			valStart := i
			i++
			for i < len(line) {
				if line[i] == '\\' && i+1 < len(line) {
					i += 2
					continue
				}
				if line[i] == '"' {
					i++
					break
				}
				i++
			}
			unquoted, err := strconv.Unquote(line[valStart:i])
			if err != nil {
				t.Fatalf("failed to unquote value %q in line %q: %v", line[valStart:i], line, err)
			}
			val = unquoted
		} else {
			valStart := i
			for i < len(line) && line[i] != ' ' {
				i++
			}
			val = line[valStart:i]
		}

		// Expand dotted keys (e.g. a.b=c) into nested maps as expected by slogtest.
		parts := strings.Split(key, ".")
		curr := m
		for _, p := range parts[:len(parts)-1] {
			next, ok := curr[p].(map[string]any)
			if !ok {
				next = make(map[string]any)
				curr[p] = next
			}
			curr = next
		}
		curr[parts[len(parts)-1]] = val
	}
	return m
}

func FuzzParseLevel(f *testing.F) {
	f.Add("")
	f.Add("debug")
	f.Add("INFO")
	f.Add("WARNING")
	f.Add("ERROR+4")
	f.Add("-4")
	f.Add("unknown-level")

	f.Fuzz(func(_ *testing.T, input string) {
		_, _ = ParseLevel(input)
		_ = ParseLevelOrDefault(input, slog.LevelInfo)
	})
}

func TestTraceExtractionWithGroup(t *testing.T) {
	traceID, err := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	if err != nil {
		t.Fatalf("TraceIDFromHex: %v", err)
	}
	spanID, err := trace.SpanIDFromHex("00f067aa0ba902b7")
	if err != nil {
		t.Fatalf("SpanIDFromHex: %v", err)
	}
	ctx := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
	}))

	var buf bytes.Buffer
	logger := NewLogger(Options{
		Writer:      &buf,
		ServiceName: "orders",
	}).WithGroup("db").With("table", "users")

	logger.InfoContext(ctx, "query ran", "rows", 3)

	line := buf.String()
	for _, want := range []string{
		"service.name=orders",
		"trace_id=4bf92f3577b34da6a3ce929d0e0e4736",
		"span_id=00f067aa0ba902b7",
		"db.table=users",
		"db.rows=3",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("grouped log %q missing %q", line, want)
		}
	}
	if strings.Contains(line, "db.trace_id=") {
		t.Errorf("trace_id should be top-level, not nested under db: %q", line)
	}
}

func TestColorModeEscapesControlCharacters(t *testing.T) {
	var buf bytes.Buffer
	logger := NewLogger(Options{
		Writer: &buf,
		Color:  true,
	})
	logger.Info("line1\nline2\x1b[31mred")

	out := buf.String()
	// Should remain a single log line with newline and ESC quoted.
	if strings.Count(out, "\n") != 1 {
		t.Errorf("expected single line output, got %q", out)
	}
	if !strings.Contains(out, `\nline2\x1b[31mred`) {
		t.Errorf("expected escaped control characters in %q", out)
	}

	// C1 control character (U+009B / 8-bit CSI) and raw non-UTF-8 byte 0x9b must both be escaped.
	buf.Reset()
	logger.Info("c1\u009b31mred")
	if strings.Contains(buf.String(), "\u009b") {
		t.Errorf("C1 control character was not escaped: %q", buf.String())
	}
	buf.Reset()
	logger.Info("raw\x9b31mred")
	if strings.Contains(buf.String(), "\x9b") || !strings.Contains(buf.String(), `\x9b`) {
		t.Errorf("raw non-UTF-8 0x9b byte was not escaped: %q", buf.String())
	}
	// Valid UTF-8 (including U+FFFD) passes through unquoted.
	if got := sanitizeColorText("café \ufffd"); got != "café \ufffd" {
		t.Errorf("valid UTF-8 was unexpectedly quoted: %q", got)
	}
}

func TestColorModePreservesUserAttrsAndCleanSpacingAndLevelColors(t *testing.T) {
	// User attrs named "time", "level", "msg" (both via With and per-record) must not be dropped.
	var buf bytes.Buffer
	logger := NewLogger(Options{
		Writer: &buf,
		Color:  true,
	}).With(slog.String("msg", "from-with"))
	logger.Info("primary", slog.String("time", "3ms"), slog.String("level", "gold"))
	out := buf.String()
	for _, want := range []string{"primary", "msg=from-with", "time=3ms", "level=gold"} {
		if !strings.Contains(out, want) {
			t.Errorf("color output %q missing %q", out, want)
		}
	}

	// Dropping msg via ReplaceAttr must not leave double spaces.
	buf.Reset()
	dropMsgLogger := NewLogger(Options{
		Writer: &buf,
		Color:  true,
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if len(groups) == 0 && a.Key == slog.MessageKey {
				return slog.Attr{}
			}
			return a
		},
	})
	dropMsgLogger.Info("dropped", slog.String("k", "v"))
	if strings.Contains(buf.String(), "  \033[90m") {
		t.Errorf("expected single space before attrs when msg dropped, got %q", buf.String())
	}

	// Level between DEBUG and INFO (e.g., DEBUG+2 = -2) uses gray, not INFO cyan.
	if got := colorizeLevel(slog.LevelDebug+2, "DEBUG+2"); !strings.HasPrefix(got, "\033[37m") {
		t.Errorf("colorizeLevel(DEBUG+2) = %q, want gray (37)", got)
	}
	if got := colorizeLevel(slog.LevelInfo, "INFO"); !strings.HasPrefix(got, "\033[36m") {
		t.Errorf("colorizeLevel(INFO) = %q, want cyan (36)", got)
	}

	// Empty group named trace_id must not suppress automatic trace_id extraction.
	traceID, _ := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	spanID, _ := trace.SpanIDFromHex("00f067aa0ba902b7")
	ctx := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
	}))
	buf.Reset()
	traceLogger := NewLogger(Options{Writer: &buf}).With(slog.Group("trace_id"))
	traceLogger.InfoContext(ctx, "hello", slog.Group("span_id"))
	if !strings.Contains(buf.String(), "trace_id=4bf92f3577b34da6a3ce929d0e0e4736") ||
		!strings.Contains(buf.String(), "span_id=00f067aa0ba902b7") {
		t.Errorf("empty groups suppressed trace extraction: %q", buf.String())
	}
}

type panicOnceWriter struct {
	panicked bool
	buf      bytes.Buffer
}

func (w *panicOnceWriter) Write(p []byte) (int, error) {
	if !w.panicked {
		w.panicked = true
		panic("writer boom")
	}
	return w.buf.Write(p)
}

func TestColorModeMutexUnlocksOnPanic(t *testing.T) {
	t.Run("Writer panic does not deadlock subsequent logs", func(t *testing.T) {
		pw := &panicOnceWriter{}
		logger := NewLogger(Options{Writer: pw, Color: true})

		func() {
			defer func() { _ = recover() }()
			logger.Info("first")
		}()

		logger.Info("second")
		if !strings.Contains(pw.buf.String(), "second") {
			t.Errorf("expected second log after recovered panic, got %q", pw.buf.String())
		}
	})

	t.Run("ReplaceAttr panic in WithAttrs and grouped trace replay does not deadlock", func(t *testing.T) {
		var buf bytes.Buffer
		shouldPanic := true
		h := NewHandler(Options{
			Writer: &buf,
			Color:  true,
			ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
				if shouldPanic && a.Key == "boom" {
					panic("replace boom")
				}
				return a
			},
		})

		// Panic inside WithAttrs lock.
		func() {
			defer func() { _ = recover() }()
			_ = h.WithAttrs([]slog.Attr{slog.String("boom", "1")})
		}()

		// Panic inside grouped trace replay lock.
		shouldPanic = false
		grouped := h.WithGroup("g").WithAttrs([]slog.Attr{slog.String("boom", "2")})
		traceID, _ := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
		spanID, _ := trace.SpanIDFromHex("00f067aa0ba902b7")
		ctx := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
			TraceID:    traceID,
			SpanID:     spanID,
			TraceFlags: trace.FlagsSampled,
		}))
		shouldPanic = true
		func() {
			defer func() { _ = recover() }()
			slog.New(grouped).InfoContext(ctx, "trigger")
		}()

		// Subsequent call must succeed without deadlocking.
		shouldPanic = false
		slog.New(grouped).InfoContext(ctx, "recovered")
		if !strings.Contains(buf.String(), "recovered") {
			t.Errorf("expected log after recovered panic, got %q", buf.String())
		}
	})
}

var errWriteFailed = errors.New("write failed")

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errWriteFailed }

func TestHandlerNilAndZeroValueDoNotPanic(t *testing.T) {
	ctx := context.Background()
	rec := slog.NewRecord(time.Now(), slog.LevelError, "msg", 0)

	for name, h := range map[string]*Handler{"nil": nil, "zero": {}} {
		t.Run(name, func(t *testing.T) {
			if h.Enabled(ctx, slog.LevelError) {
				t.Error("Enabled() = true, want false")
			}
			if err := h.Handle(ctx, rec); !errors.Is(err, ErrUninitialized) {
				t.Errorf("Handle() error = %v, want ErrUninitialized", err)
			}
			if got := h.WithAttrs([]slog.Attr{slog.Int("a", 1)}); got != slog.Handler(h) {
				t.Error("WithAttrs() did not return the receiver unchanged")
			}
			if got := h.WithGroup("g"); got != slog.Handler(h) {
				t.Error("WithGroup() did not return the receiver unchanged")
			}
			// A logger built on an uninitialized handler must not panic.
			slog.New(h).With("k", "v").WithGroup("g").Error("msg")
		})
	}
}

func TestHandleWrapsErrWrite(t *testing.T) {
	ctx := context.Background()
	rec := slog.NewRecord(time.Now(), slog.LevelInfo, "msg", 0)

	for name, color := range map[string]bool{"plain": false, "color": true} {
		t.Run(name, func(t *testing.T) {
			h := NewHandler(Options{Writer: failingWriter{}, Color: color})
			err := h.Handle(ctx, rec)
			if !errors.Is(err, ErrWrite) {
				t.Errorf("Handle() error = %v, want ErrWrite", err)
			}
			if !errors.Is(err, errWriteFailed) {
				t.Errorf("Handle() error = %v, want wrapped writer error", err)
			}
		})
	}
}

func testSpanContext(tb testing.TB) context.Context {
	tb.Helper()
	traceID, err := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	if err != nil {
		tb.Fatal(err)
	}
	spanID, err := trace.SpanIDFromHex("00f067aa0ba902b7")
	if err != nil {
		tb.Fatal(err)
	}
	return trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
	}))
}

// topLevelKey matches a top-level key (not one prefixed with a group name).
func topLevelKey(key string) *regexp.Regexp {
	return regexp.MustCompile(`(^| )` + regexp.QuoteMeta(key) + `=(\S+)`)
}

func TestTraceDeduplicationRules(t *testing.T) {
	const autoTrace, autoSpan = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
	tests := []struct {
		name      string
		log       func(l *slog.Logger, ctx context.Context)
		wantTrace []string // top-level trace_id values, in order
		wantSpan  []string
		contains  string
	}{
		{
			name:      "record trace_id wins, span_id added",
			log:       func(l *slog.Logger, ctx context.Context) { l.InfoContext(ctx, "m", "trace_id", "mine") },
			wantTrace: []string{"mine"},
			wantSpan:  []string{autoSpan},
		},
		{
			name: "record inline group counts as top level",
			log: func(l *slog.Logger, ctx context.Context) {
				l.InfoContext(ctx, "m", slog.Group("", slog.String("trace_id", "mine"), slog.String("span_id", "s")))
			},
			wantTrace: []string{"mine"},
			wantSpan:  []string{"s"},
		},
		{
			name: "record named group does not count",
			log: func(l *slog.Logger, ctx context.Context) {
				l.InfoContext(ctx, "m", slog.Group("req", slog.String("trace_id", "mine")))
			},
			wantTrace: []string{autoTrace},
			wantSpan:  []string{autoSpan},
			contains:  "req.trace_id=mine",
		},
		{
			name:      "With trace_id at top level suppresses extraction",
			log:       func(l *slog.Logger, ctx context.Context) { l.With("trace_id", "mine").InfoContext(ctx, "m") },
			wantTrace: []string{"mine"},
			wantSpan:  []string{autoSpan},
		},
		{
			name: "With inline group counts as top level",
			log: func(l *slog.Logger, ctx context.Context) {
				l.With(slog.Group("", slog.String("span_id", "s"))).InfoContext(ctx, "m")
			},
			wantTrace: []string{autoTrace},
			wantSpan:  []string{"s"},
		},
		{
			name: "With inside a group does not count",
			log: func(l *slog.Logger, ctx context.Context) {
				l.WithGroup("g").With("trace_id", "mine").InfoContext(ctx, "m")
			},
			wantTrace: []string{autoTrace},
			wantSpan:  []string{autoSpan},
			contains:  "g.trace_id=mine",
		},
		{
			name: "With before a group still counts",
			log: func(l *slog.Logger, ctx context.Context) {
				l.With("trace_id", "mine").WithGroup("g").InfoContext(ctx, "m", "k", "v")
			},
			wantTrace: []string{"mine"},
			wantSpan:  []string{autoSpan},
			contains:  "g.k=v",
		},
		{
			name:      "no span in context",
			log:       func(l *slog.Logger, _ context.Context) { l.InfoContext(context.Background(), "m") },
			wantTrace: nil,
			wantSpan:  nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			tt.log(NewLogger(Options{Writer: &buf}), testSpanContext(t))
			line := strings.TrimSpace(buf.String())
			for key, want := range map[string][]string{"trace_id": tt.wantTrace, "span_id": tt.wantSpan} {
				var got []string
				for _, m := range topLevelKey(key).FindAllStringSubmatch(line, -1) {
					got = append(got, m[2])
				}
				if strings.Join(got, ",") != strings.Join(want, ",") {
					t.Errorf("top-level %s = %v, want %v in %q", key, got, want, line)
				}
			}
			if tt.contains != "" && !strings.Contains(line, tt.contains) {
				t.Errorf("line %q missing %q", line, tt.contains)
			}
		})
	}
}

func TestColorizeLevel(t *testing.T) {
	tests := []struct {
		level slog.Level
		code  int
	}{
		{slog.LevelDebug, ansiLightGray},
		{slog.LevelDebug + 2, ansiLightGray},
		{slog.LevelInfo, ansiCyan},
		{slog.LevelInfo + 2, ansiLightBlue},
		{slog.LevelWarn, ansiLightYellow},
		{slog.LevelWarn + 2, ansiLightYellow},
		{slog.LevelError, ansiLightRed},
		{slog.LevelError + 4, ansiLightPurple},
	}
	for _, tt := range tests {
		want := "\033[" + strconv.Itoa(tt.code) + "mX" + ansiReset
		if got := colorizeLevel(tt.level, "X"); got != want {
			t.Errorf("colorizeLevel(%v) = %q, want %q", tt.level, got, want)
		}
	}
}

func BenchmarkHandle(b *testing.B) {
	ctx := testSpanContext(b)
	cases := []struct {
		name   string
		logger *slog.Logger
		ctx    context.Context
	}{
		{"plain", NewLogger(Options{Writer: io.Discard}).With("app", "x"), context.Background()},
		{"plain_with_trace", NewLogger(Options{Writer: io.Discard}).With("app", "x"), ctx},
		{"grouped", NewLogger(Options{Writer: io.Discard}).With("app", "x").WithGroup("req").With("id", 1).WithGroup("db"), context.Background()},
		{"grouped_with_trace", NewLogger(Options{Writer: io.Discard}).With("app", "x").WithGroup("req").With("id", 1).WithGroup("db"), ctx},
		{"color", NewLogger(Options{Writer: io.Discard, Color: true}).With("app", "x"), ctx},
	}
	for _, c := range cases {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				c.logger.InfoContext(c.ctx, "request handled", "status", 200, "duration", time.Millisecond)
			}
		})
	}
}
