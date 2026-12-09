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
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, loggerKey, logger)
}

// FromContext returns the *slog.Logger stored in ctx, or slog.Default() if absent or nil.
func FromContext(ctx context.Context) *slog.Logger {
	if ctx == nil {
		return slog.Default()
	}
	if logger, ok := ctx.Value(loggerKey).(*slog.Logger); ok && logger != nil {
		return logger
	}
	return slog.Default()
}

// With returns a derived context whose logger has the given slog attributes attached
// (in the same format accepted by (*slog.Logger).With).
func With(ctx context.Context, args ...any) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(args) == 0 {
		return ctx
	}
	return WithLogger(ctx, FromContext(ctx).With(args...))
}

// WithAttrs returns a derived context whose logger has the given strongly typed
// slog.Attr values attached.
func WithAttrs(ctx context.Context, attrs ...slog.Attr) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(attrs) == 0 {
		return ctx
	}
	return WithLogger(ctx, slog.New(FromContext(ctx).Handler().WithAttrs(slices.Clone(attrs))))
}

// WithGroup returns a derived context whose logger starts a new attribute group.
// If name is empty, ctx is returned unchanged.
func WithGroup(ctx context.Context, name string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if name == "" {
		return ctx
	}
	return WithLogger(ctx, FromContext(ctx).WithGroup(name))
}

func logArgs(ctx context.Context, level slog.Level, msg string, args ...any) {
	if ctx == nil {
		ctx = context.Background()
	}
	logger := FromContext(ctx)
	if !logger.Enabled(ctx, level) {
		return
	}
	var pcs [1]uintptr
	// Skip runtime.Callers, logArgs, and the exported helper (Debug/Info/Warn/Error).
	runtime.Callers(3, pcs[:])
	r := slog.NewRecord(time.Now(), level, msg, pcs[0])
	r.Add(args...)
	//nolint:errcheck,gosec // Matches stdlib slog.Logger behavior of ignoring handler write errors.
	_ = logger.Handler().Handle(ctx, r)
}

// Debug logs at slog.LevelDebug using the logger in ctx, forwarding ctx so
// context-aware handlers (such as logfmt.Handler) preserve OpenTelemetry trace correlation.
func Debug(ctx context.Context, msg string, args ...any) {
	logArgs(ctx, slog.LevelDebug, msg, args...)
}

// Info logs at slog.LevelInfo using the logger in ctx, forwarding ctx for trace correlation.
func Info(ctx context.Context, msg string, args ...any) {
	logArgs(ctx, slog.LevelInfo, msg, args...)
}

// Warn logs at slog.LevelWarn using the logger in ctx, forwarding ctx for trace correlation.
func Warn(ctx context.Context, msg string, args ...any) {
	logArgs(ctx, slog.LevelWarn, msg, args...)
}

// Error logs at slog.LevelError using the logger in ctx, forwarding ctx for trace correlation.
func Error(ctx context.Context, msg string, args ...any) {
	logArgs(ctx, slog.LevelError, msg, args...)
}

// LogAttrs logs at level with strongly typed slog.Attr values using the logger in ctx,
// forwarding ctx for trace correlation.
func LogAttrs(ctx context.Context, level slog.Level, msg string, attrs ...slog.Attr) {
	if ctx == nil {
		ctx = context.Background()
	}
	logger := FromContext(ctx)
	if !logger.Enabled(ctx, level) {
		return
	}
	var pcs [1]uintptr
	runtime.Callers(2, pcs[:])
	r := slog.NewRecord(time.Now(), level, msg, pcs[0])
	r.AddAttrs(attrs...)
	//nolint:errcheck,gosec // Matches stdlib slog.Logger behavior of ignoring handler write errors.
	_ = logger.Handler().Handle(ctx, r)
}
