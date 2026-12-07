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
	"strconv"
	"strings"
	"sync"
	"time"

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
	inner         slog.Handler
	replaceAttr   func([]string, slog.Attr) slog.Attr
	writer        io.Writer
	buf           *bytes.Buffer
	mu            *sync.Mutex
	color         bool
	disableTrace  bool
	hasTraceAttrs bool
	groupDepth    int
}

// NewHandler creates a new logfmt Handler configured with opts.
// If opts is nil, production defaults are used: os.Stdout writer, slog.LevelInfo,
// UTC RFC3339Nano timestamps, automatic OpenTelemetry trace correlation, and no ANSI colors.
func NewHandler(opts *Options) *Handler {
	if opts == nil {
		opts = &Options{}
	}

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
	)

	if opts.Color {
		buf = &bytes.Buffer{}
		mu = &sync.Mutex{}
		inner = slog.NewTextHandler(buf, &slog.HandlerOptions{
			Level:       opts.Level,
			AddSource:   opts.AddSource,
			ReplaceAttr: suppressDefaults(opts.ReplaceAttr),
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
		color:        opts.Color,
		disableTrace: opts.DisableTrace,
	}
}

// NewLogger creates a *slog.Logger backed by NewHandler(opts).
func NewLogger(opts *Options) *slog.Logger {
	return slog.New(NewHandler(opts))
}

// Enabled reports whether the handler handles records at the given level.
func (h *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

// WithAttrs returns a new Handler whose attributes consist of both the receiver's
// attributes and attrs.
func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	hasTrace := h.hasTraceAttrs || (h.groupDepth == 0 && attrsContainTraceID(attrs))
	return &Handler{
		inner:         h.inner.WithAttrs(attrs),
		replaceAttr:   h.replaceAttr,
		writer:        h.writer,
		buf:           h.buf,
		mu:            h.mu,
		color:         h.color,
		disableTrace:  h.disableTrace,
		hasTraceAttrs: hasTrace,
		groupDepth:    h.groupDepth,
	}
}

// WithGroup returns a new Handler with the given group appended to the receiver's
// existing groups. If name is empty, it returns the receiver unchanged.
func (h *Handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &Handler{
		inner:         h.inner.WithGroup(name),
		replaceAttr:   h.replaceAttr,
		writer:        h.writer,
		buf:           h.buf,
		mu:            h.mu,
		color:         h.color,
		disableTrace:  h.disableTrace,
		hasTraceAttrs: h.hasTraceAttrs,
		groupDepth:    h.groupDepth + 1,
	}
}

// Handle formats and writes a single slog.Record.
func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	if !h.disableTrace && !h.hasTraceAttrs && h.groupDepth == 0 && ctx != nil {
		if sc := trace.SpanContextFromContext(ctx); sc.IsValid() && !recordHasTraceID(r) {
			r = r.Clone()
			r.AddAttrs(
				slog.String("trace_id", sc.TraceID().String()),
				slog.String("span_id", sc.SpanID().String()),
			)
		}
	}

	if h.color {
		return h.handleColor(ctx, r)
	}

	if err := h.inner.Handle(ctx, r); err != nil {
		return fmt.Errorf("logfmt: handling record: %w", err)
	}
	return nil
}

func (h *Handler) handleColor(ctx context.Context, r slog.Record) error {
	var timestamp string
	if !r.Time.IsZero() {
		timeAttr := slog.Time(slog.TimeKey, r.Time.UTC())
		if h.replaceAttr != nil {
			timeAttr = h.replaceAttr(nil, timeAttr)
		}
		if !timeAttr.Equal(slog.Attr{}) {
			var ts string
			if timeAttr.Value.Kind() == slog.KindTime {
				ts = timeAttr.Value.Time().UTC().Format(devTimeFormat)
			} else {
				ts = timeAttr.Value.String()
			}
			timestamp = colorize(ansiLightGray, ts)
		}
	}

	var level string
	levelAttr := slog.Attr{
		Key:   slog.LevelKey,
		Value: slog.AnyValue(r.Level),
	}
	if h.replaceAttr != nil {
		levelAttr = h.replaceAttr(nil, levelAttr)
	}
	if !levelAttr.Equal(slog.Attr{}) {
		levelStr := fmt.Sprintf("%-5s", levelAttr.Value.String())
		level = colorizeLevel(r.Level, levelStr)
	}

	var msg string
	msgAttr := slog.String(slog.MessageKey, r.Message)
	if h.replaceAttr != nil {
		msgAttr = h.replaceAttr(nil, msgAttr)
	}
	if !msgAttr.Equal(slog.Attr{}) {
		msg = colorize(ansiWhite, msgAttr.Value.String())
	}

	attrText, err := h.formatColorAttrs(ctx, r)
	if err != nil {
		return err
	}

	var out strings.Builder
	if timestamp != "" {
		out.WriteString(timestamp)
		out.WriteByte(' ')
	}
	if level != "" {
		out.WriteString(level)
		out.WriteByte(' ')
	}
	if msg != "" {
		out.WriteString(msg)
	}
	if attrText != "" {
		if out.Len() > 0 {
			out.WriteByte(' ')
		}
		out.WriteString(colorize(ansiDarkGray, attrText))
	}
	out.WriteByte('\n')

	h.mu.Lock()
	_, err = io.WriteString(h.writer, out.String())
	h.mu.Unlock()
	if err != nil {
		return fmt.Errorf("logfmt: writing record: %w", err)
	}
	return nil
}

func (h *Handler) formatColorAttrs(ctx context.Context, r slog.Record) (string, error) {
	h.mu.Lock()
	defer func() {
		h.buf.Reset()
		h.mu.Unlock()
	}()

	if err := h.inner.Handle(ctx, r); err != nil {
		return "", fmt.Errorf("logfmt: formatting attributes: %w", err)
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

func suppressDefaults(next func([]string, slog.Attr) slog.Attr) func([]string, slog.Attr) slog.Attr {
	return func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) == 0 && (a.Key == slog.TimeKey ||
			a.Key == slog.LevelKey ||
			a.Key == slog.MessageKey) {
			return slog.Attr{}
		}
		if next != nil {
			return next(groups, a)
		}
		return a
	}
}

func attrsContainTraceID(attrs []slog.Attr) bool {
	for _, a := range attrs {
		if a.Key == "trace_id" {
			return true
		}
	}
	return false
}

func recordHasTraceID(r slog.Record) bool {
	found := false
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "trace_id" {
			found = true
			return false
		}
		return true
	})
	return found
}

func colorize(code int, v string) string {
	return "\033[" + strconv.Itoa(code) + "m" + v + ansiReset
}

func colorizeLevel(level slog.Level, text string) string {
	switch {
	case level <= slog.LevelDebug:
		return colorize(ansiLightGray, text)
	case level <= slog.LevelInfo:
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
