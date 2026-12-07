// Package stackdriver provides a Google Cloud Logging (Stackdriver) log/slog handler and HTTP middleware.
package stackdriver

import (
	"context"
	"fmt"
	"log/slog"
)

const (
	attrErrorTypeKey = "@type"
	attrErrorTypeVal = "type.googleapis.com/google.devtools.clouderrorreporting.v1beta1.ReportedErrorEvent"
)

// Handler wraps a slog.Handler to emit Google Cloud Logging compatible JSON records.
type Handler struct {
	h slog.Handler
}

// Enabled reports whether the handler handles records at the given level.
func (h *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.h.Enabled(ctx, level)
}

// WithAttrs returns a new Handler with additional attributes.
func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &Handler{h: h.h.WithAttrs(attrs)}
}

// WithGroup returns a new Handler with the given attribute group.
func (h *Handler) WithGroup(name string) slog.Handler {
	return &Handler{h: h.h.WithGroup(name)}
}

// Handle delegates record formatting to the underlying handler, adding Cloud Error Reporting
// metadata for error-level and higher records.
func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	if r.Level >= slog.LevelError {
		r.AddAttrs(slog.String(attrErrorTypeKey, attrErrorTypeVal))
	}
	if err := h.h.Handle(ctx, r); err != nil {
		return fmt.Errorf("error when calling nested handler's Handle: %w", err)
	}
	return nil
}
