// Package logfmt provides a log/slog handler that emits logfmt records suitable for
// Kubernetes pod logs scraped by an OpenTelemetry Collector into ClickHouse, with an
// optional colorized compact mode for local development.
package logfmt

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/otel/trace"
)

const (
	devTimeFormat = "15:04:05.000"

	ansiReset       = "\033[0m"
	ansiCyan        = 36
	ansiLightGray   = 37
	ansiDarkGray    = 90
	ansiLightRed    = 91
	ansiLightYellow = 93
	ansiLightBlue   = 94
	ansiLightPurple = 95
	ansiWhite       = 97
)

type handlerOp struct {
	group string
	attrs []slog.Attr
}

const maxRetainedBufCap = 16 << 10

type builtinSkipState struct {
	time  bool
	level bool
	msg   bool
}

// Options configures a logfmt Handler.
type Options struct {
	// Writer is the destination for log records. Defaults to os.Stdout.
	Writer io.Writer
	// Level reports the minimum record level that will be logged.
	// If nil, defaults to slog.LevelInfo.
	Level slog.Leveler
	// AddSource includes the source code position of the log call when true.
	AddSource bool
	// ServiceName attaches a static "service.name" attribute when non-empty.
	ServiceName string
	// ServiceVersion attaches a static "service.version" attribute when non-empty.
	ServiceVersion string
	// DisableTrace disables automatic extraction of OpenTelemetry trace_id and span_id
	// attributes from context.Context. Trace extraction is enabled by default.
	DisableTrace bool
	// Color enables compact, ANSI-colorized logfmt output intended for local development.
	// Leave false (the default) in Kubernetes/production so log collectors parse clean logfmt.
	Color bool
	// ReplaceAttr rewrites each non-group attribute before it is logged.
	ReplaceAttr func(groups []string, a slog.Attr) slog.Attr
}

// Handler is a log/slog.Handler that writes logfmt records using the standard library's
// slog.TextHandler with UTC RFC3339Nano timestamps, automatic OpenTelemetry trace
// correlation, optional static service attributes, and an optional colorized dev mode.
type Handler struct {
	inner        slog.Handler
	base         slog.Handler // top-level handler captured before entering the first group
	ops          []handlerOp  // group/attr operations applied after base
	replaceAttr  func([]string, slog.Attr) slog.Attr
	writer       io.Writer
	buf          *bytes.Buffer
	mu           *sync.Mutex
	skip         *builtinSkipState
	color        bool
	disableTrace bool
	hasTraceID   bool
	hasSpanID    bool
	groupDepth   int
}

// NewHandler creates a new logfmt Handler configured with opts.
// The zero Options value gives production defaults: os.Stdout writer, slog.LevelInfo,
// UTC RFC3339Nano timestamps, automatic OpenTelemetry trace correlation, and no ANSI colors.
func NewHandler(opts Options) *Handler {
	writer := opts.Writer
	if writer == nil {
		writer = os.Stdout
	}

	var baseAttrs []slog.Attr
	if opts.ServiceName != "" {
		baseAttrs = append(baseAttrs, slog.String("service.name", opts.ServiceName))
	}
	if opts.ServiceVersion != "" {
		baseAttrs = append(baseAttrs, slog.String("service.version", opts.ServiceVersion))
	}

	var (
		inner slog.Handler
		buf   *bytes.Buffer
		mu    *sync.Mutex
		skip  *builtinSkipState
	)

	if opts.Color {
		buf = &bytes.Buffer{}
		mu = &sync.Mutex{}
		skip = &builtinSkipState{}
		inner = slog.NewTextHandler(buf, &slog.HandlerOptions{
			Level:       opts.Level,
			AddSource:   opts.AddSource,
			ReplaceAttr: suppressDefaults(skip, opts.ReplaceAttr),
		})
	} else {
		inner = slog.NewTextHandler(writer, &slog.HandlerOptions{
			Level:       opts.Level,
			AddSource:   opts.AddSource,
			ReplaceAttr: formatUTCAttr(opts.ReplaceAttr),
		})
	}

	if len(baseAttrs) > 0 {
		inner = inner.WithAttrs(baseAttrs)
	}

	return &Handler{
		inner:        inner,
		replaceAttr:  opts.ReplaceAttr,
		writer:       writer,
		buf:          buf,
		mu:           mu,
		skip:         skip,
		color:        opts.Color,
		disableTrace: opts.DisableTrace,
	}
}

// isReady reports whether h was initialized by NewHandler.
func (h *Handler) isReady() bool {
	return h != nil && h.inner != nil
}

// NewLogger creates a *slog.Logger backed by NewHandler(opts).
func NewLogger(opts Options) *slog.Logger {
	return slog.New(NewHandler(opts))
}

// Enabled reports whether the handler handles records at the given level.
// It returns false when h is nil or was not created with NewHandler.
func (h *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	if !h.isReady() {
		return false
	}
	return h.inner.Enabled(ctx, level)
}

// WithAttrs returns a new Handler whose attributes consist of both the receiver's
// attributes and attrs. It returns the receiver unchanged when h is nil or was not
// created with NewHandler.
func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 || !h.isReady() {
		return h
	}
	hasTraceID := h.hasTraceID
	hasSpanID := h.hasSpanID
	if h.groupDepth == 0 {
		tFound, sFound := attrsContainTrace(attrs)
		hasTraceID = hasTraceID || tFound
		hasSpanID = hasSpanID || sFound
	}

	var ops []handlerOp
	if h.groupDepth > 0 {
		ops = make([]handlerOp, len(h.ops), len(h.ops)+1)
		copy(ops, h.ops)
		ops = append(ops, handlerOp{attrs: slices.Clone(attrs)})
	}

	nextInner := h.withInnerAttrs(attrs)

	return &Handler{
		inner:        nextInner,
		base:         h.base,
		ops:          ops,
		replaceAttr:  h.replaceAttr,
		writer:       h.writer,
		buf:          h.buf,
		mu:           h.mu,
		skip:         h.skip,
		color:        h.color,
		disableTrace: h.disableTrace,
		hasTraceID:   hasTraceID,
		hasSpanID:    hasSpanID,
		groupDepth:   h.groupDepth,
	}
}

// WithGroup returns a new Handler with the given group appended to the receiver's
// existing groups. If name is empty, it returns the receiver unchanged.
// Automatic OpenTelemetry trace_id and span_id extraction continues to emit at the
// top level even when one or more groups are active. It returns the receiver unchanged
// when h is nil or was not created with NewHandler.
func (h *Handler) WithGroup(name string) slog.Handler {
	if name == "" || !h.isReady() {
		return h
	}
	base := h.base
	if h.groupDepth == 0 {
		base = h.inner
	}
	ops := make([]handlerOp, len(h.ops), len(h.ops)+1)
	copy(ops, h.ops)
	ops = append(ops, handlerOp{group: name})

	return &Handler{
		inner:        h.inner.WithGroup(name),
		base:         base,
		ops:          ops,
		replaceAttr:  h.replaceAttr,
		writer:       h.writer,
		buf:          h.buf,
		mu:           h.mu,
		skip:         h.skip,
		color:        h.color,
		disableTrace: h.disableTrace,
		hasTraceID:   h.hasTraceID,
		hasSpanID:    h.hasSpanID,
		groupDepth:   h.groupDepth + 1,
	}
}

// Handle formats and writes a single slog.Record. It returns ErrUninitialized when h is
// nil or was not created with NewHandler.
func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	if !h.isReady() {
		return ErrUninitialized
	}
	target := h.inner

	if !h.disableTrace && ctx != nil {
		if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
			if h.groupDepth == 0 {
				recTrace, recSpan := recordHasTrace(r)
				needTrace := !h.hasTraceID && !recTrace
				needSpan := !h.hasSpanID && !recSpan
				if needTrace || needSpan {
					r = r.Clone()
					if needTrace {
						r.AddAttrs(slog.String("trace_id", sc.TraceID().String()))
					}
					if needSpan {
						r.AddAttrs(slog.String("span_id", sc.SpanID().String()))
					}
				}
			} else if h.base != nil && (!h.hasTraceID || !h.hasSpanID) {
				var traceAttrs []slog.Attr
				if !h.hasTraceID {
					traceAttrs = append(traceAttrs, slog.String("trace_id", sc.TraceID().String()))
				}
				if !h.hasSpanID {
					traceAttrs = append(traceAttrs, slog.String("span_id", sc.SpanID().String()))
				}
				target = h.replayGroupedWithTrace(traceAttrs)
			}
		}
	}

	if h.color {
		return h.handleColor(ctx, target, r)
	}

	if err := target.Handle(ctx, r); err != nil {
		return fmt.Errorf("%w: %w", ErrWrite, err)
	}
	return nil
}

func (h *Handler) handleColor(ctx context.Context, target slog.Handler, r slog.Record) error {
	var timestamp string
	if !r.Time.IsZero() {
		timeAttr := slog.Time(slog.TimeKey, r.Time.UTC())
		if h.replaceAttr != nil {
			timeAttr = h.replaceAttr(nil, timeAttr)
		}
		timeAttr.Value = timeAttr.Value.Resolve()
		if !timeAttr.Equal(slog.Attr{}) {
			var ts string
			if timeAttr.Value.Kind() == slog.KindTime {
				ts = timeAttr.Value.Time().UTC().Format(devTimeFormat)
			} else {
				ts = sanitizeColorText(timeAttr.Value.String())
			}
			if ts != "" {
				timestamp = colorize(ansiLightGray, ts)
			}
		}
	}

	var level string
	levelVal := r.Level
	levelAttr := slog.Attr{
		Key:   slog.LevelKey,
		Value: slog.AnyValue(r.Level),
	}
	if h.replaceAttr != nil {
		levelAttr = h.replaceAttr(nil, levelAttr)
		levelAttr.Value = levelAttr.Value.Resolve()
		if replaced, ok := levelAttr.Value.Any().(slog.Level); ok {
			levelVal = replaced
		}
	}
	if !levelAttr.Equal(slog.Attr{}) {
		levelText := sanitizeColorText(levelAttr.Value.String())
		if levelText != "" {
			levelStr := fmt.Sprintf("%-5s", levelText)
			level = colorizeLevel(levelVal, levelStr)
		}
	}

	var msg string
	msgAttr := slog.String(slog.MessageKey, r.Message)
	if h.replaceAttr != nil {
		msgAttr = h.replaceAttr(nil, msgAttr)
		msgAttr.Value = msgAttr.Value.Resolve()
	}
	if !msgAttr.Equal(slog.Attr{}) {
		msgText := sanitizeColorText(msgAttr.Value.String())
		if msgText != "" {
			msg = colorize(ansiWhite, msgText)
		}
	}

	attrText, err := h.formatColorAttrs(ctx, target, r)
	if err != nil {
		return err
	}

	parts := make([]string, 0, 4)
	if timestamp != "" {
		parts = append(parts, timestamp)
	}
	if level != "" {
		parts = append(parts, level)
	}
	if msg != "" {
		parts = append(parts, msg)
	}
	if attrText != "" {
		parts = append(parts, colorize(ansiDarkGray, attrText))
	}
	line := strings.Join(parts, " ") + "\n"

	if err := h.writeColorLine(line); err != nil {
		return fmt.Errorf("%w: %w", ErrWrite, err)
	}
	return nil
}

func (h *Handler) withInnerAttrs(attrs []slog.Attr) slog.Handler {
	if h.color && h.mu != nil {
		h.mu.Lock()
		defer h.mu.Unlock()
	}
	return h.inner.WithAttrs(attrs)
}

func (h *Handler) replayGroupedWithTrace(traceAttrs []slog.Attr) slog.Handler {
	if h.color && h.mu != nil {
		h.mu.Lock()
		defer h.mu.Unlock()
	}
	target := h.base.WithAttrs(traceAttrs)
	for _, op := range h.ops {
		if op.group != "" {
			target = target.WithGroup(op.group)
		} else if len(op.attrs) > 0 {
			target = target.WithAttrs(op.attrs)
		}
	}
	return target
}

func (h *Handler) writeColorLine(line string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.writer, line)
	return err
}

func (h *Handler) formatColorAttrs(ctx context.Context, target slog.Handler, r slog.Record) (string, error) {
	h.mu.Lock()
	if h.skip != nil {
		h.skip.time = !r.Time.IsZero()
		h.skip.level = true
		h.skip.msg = true
	}
	defer func() {
		if h.skip != nil {
			h.skip.time = false
			h.skip.level = false
			h.skip.msg = false
		}
		if h.buf.Cap() > maxRetainedBufCap {
			*h.buf = bytes.Buffer{}
		} else {
			h.buf.Reset()
		}
		h.mu.Unlock()
	}()

	if err := target.Handle(ctx, r); err != nil {
		return "", fmt.Errorf("%w (formatting attributes): %w", ErrWrite, err)
	}
	return strings.TrimSpace(h.buf.String()), nil
}

func formatUTCAttr(next func([]string, slog.Attr) slog.Attr) func([]string, slog.Attr) slog.Attr {
	return func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) == 0 && a.Key == slog.TimeKey && a.Value.Kind() == slog.KindTime {
			a.Value = slog.TimeValue(a.Value.Time().UTC())
		}
		if next != nil {
			a = next(groups, a)
		}
		if len(groups) == 0 && a.Key == slog.TimeKey && a.Value.Kind() == slog.KindTime {
			a.Value = slog.StringValue(a.Value.Time().UTC().Format(time.RFC3339Nano))
		}
		return a
	}
}

func suppressDefaults(skip *builtinSkipState, next func([]string, slog.Attr) slog.Attr) func([]string, slog.Attr) slog.Attr {
	return func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) == 0 && skip != nil {
			switch a.Key {
			case slog.TimeKey:
				if skip.time {
					skip.time = false
					return slog.Attr{}
				}
			case slog.LevelKey:
				if skip.level {
					skip.level = false
					return slog.Attr{}
				}
			case slog.MessageKey:
				if skip.msg {
					skip.msg = false
					return slog.Attr{}
				}
			}
		}
		if next != nil {
			return next(groups, a)
		}
		return a
	}
}

func attrsContainTrace(attrs []slog.Attr) (hasTraceID, hasSpanID bool) {
	for _, a := range attrs {
		if a.Value.Kind() == slog.KindGroup {
			groupAttrs := a.Value.Group()
			if len(groupAttrs) == 0 {
				continue
			}
			if a.Key == "" {
				t, s := attrsContainTrace(groupAttrs)
				hasTraceID = hasTraceID || t
				hasSpanID = hasSpanID || s
			}
			continue
		}
		switch a.Key {
		case "trace_id":
			hasTraceID = true
		case "span_id":
			hasSpanID = true
		}
	}
	return hasTraceID, hasSpanID
}

func recordHasTrace(r slog.Record) (hasTraceID, hasSpanID bool) {
	r.Attrs(func(a slog.Attr) bool {
		if a.Value.Kind() == slog.KindGroup {
			groupAttrs := a.Value.Group()
			if len(groupAttrs) == 0 {
				return true
			}
			if a.Key == "" {
				t, s := attrsContainTrace(groupAttrs)
				hasTraceID = hasTraceID || t
				hasSpanID = hasSpanID || s
			}
			return !hasTraceID || !hasSpanID
		}
		switch a.Key {
		case "trace_id":
			hasTraceID = true
		case "span_id":
			hasSpanID = true
		}
		return !hasTraceID || !hasSpanID
	})
	return hasTraceID, hasSpanID
}

func sanitizeColorText(s string) string {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size == 1) || r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return strconv.Quote(s)
		}
		i += size
	}
	return s
}

func colorize(code int, v string) string {
	return "\033[" + strconv.Itoa(code) + "m" + v + ansiReset
}

func colorizeLevel(level slog.Level, text string) string {
	switch {
	case level < slog.LevelInfo:
		return colorize(ansiLightGray, text)
	case level == slog.LevelInfo:
		return colorize(ansiCyan, text)
	case level < slog.LevelWarn:
		return colorize(ansiLightBlue, text)
	case level < slog.LevelError:
		return colorize(ansiLightYellow, text)
	case level == slog.LevelError:
		return colorize(ansiLightRed, text)
	default:
		return colorize(ansiLightPurple, text)
	}
}
