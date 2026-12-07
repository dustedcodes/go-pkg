// Package slogctx provides helpers for storing and retrieving *slog.Logger in context.Context.
package slogctx

import (
	"context"
	"log/slog"
)

type contextKey int

const loggerKey contextKey = 0

// WithLogger adds a *slog.Logger to the given context.
// If ctx is nil, context.Background() is used.
func WithLogger(ctx context.Context, logger *slog.Logger) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, loggerKey, logger)
}

// GetLogger returns the *slog.Logger stored in ctx, or slog.Default() if absent or nil.
func GetLogger(ctx context.Context) *slog.Logger {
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
	return WithLogger(ctx, GetLogger(ctx).With(args...))
}
