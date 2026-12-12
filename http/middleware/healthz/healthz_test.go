package healthz

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dustedcodes/go-pkg/logging/slogctx"
)

func TestLivenessProbe(t *testing.T) {
	nextCalled := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusTeapot)
	})
	h := LivenessProbe(next)

	// GET /ping -> 200 pong
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ping", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "pong" {
		t.Fatalf("GET /ping: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// HEAD /ping -> 200 empty body
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodHead, "/ping", nil))
	if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
		t.Fatalf("HEAD /ping: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// POST /ping -> 405 with Allow, not passed to next
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/ping", nil))
	if nextCalled || rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /ping: code=%d allow=%q nextCalled=%v, want 405 with Allow", rec.Code, rec.Header().Get("Allow"), nextCalled)
	}

	// Other paths pass through
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ping/", nil))
	if !nextCalled || rec.Code != http.StatusTeapot {
		t.Fatalf("GET /ping/ should pass through, got code=%d nextCalled=%v", rec.Code, nextCalled)
	}
}

func TestProbe(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	ready := Probe("/readyz", func(context.Context) error { return nil })(next)
	recOK := httptest.NewRecorder()
	ready.ServeHTTP(recOK, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if recOK.Code != http.StatusOK || recOK.Body.String() != "ok" || recOK.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("readyz OK: code=%d body=%q cc=%q", recOK.Code, recOK.Body.String(), recOK.Header().Get("Cache-Control"))
	}

	unready := Probe("/readyz", func(context.Context) error { return errors.New("db down") })(next)
	recFail := httptest.NewRecorder()
	reqFail := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	reqFail = reqFail.WithContext(slogctx.WithLogger(reqFail.Context(), slog.New(slog.DiscardHandler)))
	unready.ServeHTTP(recFail, reqFail)
	if recFail.Code != http.StatusServiceUnavailable {
		t.Fatalf("readyz fail: code=%d, want 503", recFail.Code)
	}

	// Path without leading slash or with whitespace is normalized.
	normalized := Probe("  health  ", nil)(next)
	recNorm := httptest.NewRecorder()
	normalized.ServeHTTP(recNorm, httptest.NewRequest(http.MethodGet, "/health", nil))
	if recNorm.Code != http.StatusOK || recNorm.Body.String() != "ok" {
		t.Fatalf("normalized probe: code=%d body=%q", recNorm.Code, recNorm.Body.String())
	}

	// Nil next falls back to 404 for non-probe routes without panicking.
	recNil := httptest.NewRecorder()
	LivenessProbe(nil).ServeHTTP(recNil, httptest.NewRequest(http.MethodGet, "/other", nil))
	if recNil.Code != http.StatusNotFound {
		t.Fatalf("LivenessProbe(nil) /other: code=%d, want 404", recNil.Code)
	}
}

func TestProbeFailureIsLoggedNotLeaked(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	h := Probe("/ready", func(context.Context) error {
		return errors.New("dial tcp 10.0.0.5:5432: secret-dsn refused")
	})(nil)

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		logs.Reset()
		req := httptest.NewRequest(method, "/ready", nil)
		req = req.WithContext(slogctx.WithLogger(req.Context(), logger))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: code=%d cc=%q, want 503 no-store", method, rec.Code, rec.Header().Get("Cache-Control"))
		}
		if strings.Contains(rec.Body.String(), "secret") {
			t.Errorf("%s: response body %q leaks the check error", method, rec.Body.String())
		}
		if method == http.MethodHead && rec.Body.Len() != 0 {
			t.Errorf("HEAD body = %q, want empty", rec.Body.String())
		}
		if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "secret-dsn refused") || !strings.Contains(logs.String(), "url.path=/ready") {
			t.Errorf("%s: log = %q, want a Warn entry with the error and path", method, logs.String())
		}
	}
}

func TestProbeOnPingPathAnswersOK(t *testing.T) {
	rec := httptest.NewRecorder()
	Probe("", nil)(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ping", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("Probe(\"\") GET /ping: code=%d body=%q, want 200 ok", rec.Code, rec.Body.String())
	}
}

func TestProbeContextCancellation(t *testing.T) {
	h := Probe("/ready", func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})(nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil).WithContext(slogctx.WithLogger(ctx, slog.New(slog.DiscardHandler))))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("cancelled check: code=%d, want 503", rec.Code)
	}
}

type failingWriter struct{ *httptest.ResponseRecorder }

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func (failingWriter) WriteString(string) (int, error) { return 0, errors.New("broken pipe") }

func TestProbeWriteFailureIsLoggedAtDebug(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	req := httptest.NewRequest(http.MethodGet, "/ping", nil)
	req = req.WithContext(slogctx.WithLogger(req.Context(), logger))
	LivenessProbe(nil).ServeHTTP(failingWriter{httptest.NewRecorder()}, req)
	if !strings.Contains(logs.String(), "level=DEBUG") || !strings.Contains(logs.String(), "broken pipe") {
		t.Errorf("log = %q, want a Debug entry for the failed write", logs.String())
	}
}
