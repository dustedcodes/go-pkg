package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestForwardedHeaders_MultiHeaderSpoofingProtection(t *testing.T) {
	var gotRemoteAddr, gotScheme string
	h := ForwardedHeaders(1)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRemoteAddr = r.RemoteAddr
		gotScheme = r.URL.Scheme
		w.WriteHeader(http.StatusOK)
	}))

	// Attacker injects a first X-Forwarded-For header; trusted proxy appends a second header with true client IP.
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.Header.Add("X-Forwarded-For", "1.2.3.4")
	req.Header.Add("X-Forwarded-For", "203.0.113.50")
	req.Header.Set("X-Forwarded-Proto", "https")

	h.ServeHTTP(httptest.NewRecorder(), req)
	if gotRemoteAddr != "203.0.113.50" {
		t.Errorf("RemoteAddr = %q, want 203.0.113.50", gotRemoteAddr)
	}
	if gotScheme != "https" {
		t.Errorf("Scheme = %q, want https", gotScheme)
	}
}

func TestGetRealIP_ValidatesIP(t *testing.T) {
	var gotRemoteAddr string
	h := GetRealIP("X-Real-IP", "X-Forwarded-For")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRemoteAddr = r.RemoteAddr
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.0.2.1:9999"
	req.Header.Set("X-Real-IP", "not-an-ip")
	req.Header.Set("X-Forwarded-For", "2001:db8::1, 10.0.0.1")

	h.ServeHTTP(httptest.NewRecorder(), req)
	if gotRemoteAddr != "2001:db8::1" {
		t.Errorf("RemoteAddr = %q, want 2001:db8::1", gotRemoteAddr)
	}
}
