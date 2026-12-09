package logfmt

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"
)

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
			h := NewHandler(&Options{Writer: failingWriter{}, Color: color})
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
