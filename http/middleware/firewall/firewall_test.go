package firewall

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRestrictByIP_IPv4IPv6AndFailClosed(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	denyHandler := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}

	// Empty allowlist must fail closed.
	emptyMW := RestrictByIP(nil, nil)(okHandler)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	emptyMW.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("empty allowlist status = %d, want 403", rec.Code)
	}

	allowed := []net.IP{
		net.ParseIP("10.0.0.1"),
		net.ParseIP("2001:db8::1"),
		net.ParseIP("::1"),
	}
	mw := RestrictByIP(allowed, denyHandler)(okHandler)

	cases := []struct {
		remoteAddr string
		wantCode   int
	}{
		{"10.0.0.1:54321", http.StatusOK},
		{"10.0.0.1", http.StatusOK},
		{"[::1]:54321", http.StatusOK},
		{"[2001:db8::1]:8080", http.StatusOK},
		{"2001:db8::1", http.StatusOK},
		{"10.0.0.2:54321", http.StatusForbidden},
		{"[2001:db8::2]:8080", http.StatusForbidden},
		{"not-an-ip", http.StatusForbidden},
	}

	for _, tc := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = tc.remoteAddr
		mw.ServeHTTP(rec, req)
		if rec.Code != tc.wantCode {
			t.Errorf("RemoteAddr=%q status = %d, want %d", tc.remoteAddr, rec.Code, tc.wantCode)
		}
	}
}

func TestLimitRequestSize(t *testing.T) {
	handler := LimitRequestSize(5)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("0123456789"))
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
}
