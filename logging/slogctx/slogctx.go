// Package slogctx provides helpers for storing, enriching, and logging with
// a *slog.Logger carried in context.Context.
package slogctx

import (
	"context"
	"log/slog"
	"runtime"
	"slices"
	"time"
)

type contextKey int

const loggerKey contextKey = 0

// WithLogger adds a *slog.Logger to the given context.
// If ctx is nil, context.Background() is used. Passing a nil logger resets
// the context logger back to slog.Default().
func WithLogger(ctx context.Context, logger *slog.Logger) context.Context {
	return context.WithValue(ctxOrBackground(ctx), loggerKey, logger)
}

// FromContext returns the *slog.Logger stored in ctx, or slog.Default() if ctx is nil
// or holds no logger or a nil logger. It never returns nil.
func FromContext(ctx context.Context) *slog.Logger {
	if ctx == nil {
		return slog.Default()
	}
	if logger, ok := ctx.Value(loggerKey).(*slog.Logger); ok && logger != nil {
		return logger
	}
	return slog.Default()
}

// With returns a derived context whose logger has args attached: alternating key-value
// pairs and/or slog.Attr values, as accepted by (*slog.Logger).With. If args is empty, ctx
// is returned unchanged; a nil ctx is replaced with context.Background().
func With(ctx context.Context, args ...any) context.Context {
	ctx = ctxOrBackground(ctx)
	if len(args) == 0 {
		return ctx
	}
	return WithLogger(ctx, FromContext(ctx).With(args...))
}

// WithAttrs returns a derived context whose logger has the given strongly typed
// slog.Attr values attached. If attrs is empty, ctx is returned unchanged; a nil ctx is
// replaced with context.Background().
func WithAttrs(ctx context.Context, attrs ...slog.Attr) context.Context {
	ctx = ctxOrBackground(ctx)
	if len(attrs) == 0 {
		return ctx
	}
	// slog.Handler.WithAttrs may retain or modify its argument, so pass a copy.
	return WithLogger(ctx, slog.New(FromContext(ctx).Handler().WithAttrs(slices.Clone(attrs))))
}

// WithGroup returns a derived context whose logger starts a new attribute group.
// If name is empty, ctx is returned unchanged; a nil ctx is replaced with
// context.Background().
func WithGroup(ctx context.Context, name string) context.Context {
	ctx = ctxOrBackground(ctx)
	if name == "" {
		return ctx
	}
	return WithLogger(ctx, FromContext(ctx).WithGroup(name))
}

// Debug logs at slog.LevelDebug using the logger in ctx, forwarding ctx so
// context-aware handlers (such as logfmt.Handler) preserve OpenTelemetry trace correlation.
func Debug(ctx context.Context, msg string, args ...any) {
	emit(ctx, slog.LevelDebug, msg, args, nil)
}

// Info logs at slog.LevelInfo using the logger in ctx, forwarding ctx for trace correlation.
func Info(ctx context.Context, msg string, args ...any) {
	emit(ctx, slog.LevelInfo, msg, args, nil)
}

// Warn logs at slog.LevelWarn using the logger in ctx, forwarding ctx for trace correlation.
func Warn(ctx context.Context, msg string, args ...any) {
	emit(ctx, slog.LevelWarn, msg, args, nil)
}

// Error logs at slog.LevelError using the logger in ctx, forwarding ctx for trace correlation.
func Error(ctx context.Context, msg string, args ...any) {
	emit(ctx, slog.LevelError, msg, args, nil)
}

// Log logs at level with key-value pairs and/or slog.Attr values using the logger in ctx,
// forwarding ctx for trace correlation. Use it for custom levels.
func Log(ctx context.Context, level slog.Level, msg string, args ...any) {
	emit(ctx, level, msg, args, nil)
}

// LogAttrs logs at level with strongly typed slog.Attr values using the logger in ctx,
// forwarding ctx for trace correlation.
func LogAttrs(ctx context.Context, level slog.Level, msg string, attrs ...slog.Attr) {
	emit(ctx, level, msg, nil, attrs)
}

// ctxOrBackground returns ctx, or context.Background() if ctx is nil.
func ctxOrBackground(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// emit builds and handles a record like (*slog.Logger).Log/LogAttrs do, but with the
// logger taken from ctx. It must be called directly from an exported logging function so
// that the record's source location is that function's caller.
func emit(ctx context.Context, level slog.Level, msg string, args []any, attrs []slog.Attr) {
	ctx = ctxOrBackground(ctx)
	logger := FromContext(ctx)
	if !logger.Enabled(ctx, level) {
		return
	}
	var pcs [1]uintptr
	// Skip runtime.Callers, emit, and the exported logging function.
	runtime.Callers(3, pcs[:])
	r := slog.NewRecord(time.Now(), level, msg, pcs[0])
	r.Add(args...)
	r.AddAttrs(attrs...)
	//nolint:errcheck,gosec // Matches stdlib slog.Logger behavior of ignoring handler write errors.
	_ = logger.Handler().Handle(ctx, r)
}
