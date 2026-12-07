package healthz

import (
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
