package healthz

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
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

	// POST /ping passes through
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/ping", nil))
	if !nextCalled || rec.Code != http.StatusTeapot {
		t.Fatalf("POST /ping should pass through, got code=%d nextCalled=%v", rec.Code, nextCalled)
	}
}

func TestProbe_CustomPathReadinessAndNoStore(t *testing.T) {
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
	unready.ServeHTTP(recFail, httptest.NewRequest(http.MethodGet, "/readyz", nil))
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
