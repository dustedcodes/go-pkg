package firewall

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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

func TestAllowHosts_CaseInsensitiveAndFailClosed(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Empty or whitespace-only allowlist must fail closed with 421.
	emptyMW := AllowHosts([]string{"", "  "}, nil)(okHandler)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	emptyMW.ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("empty allowlist status = %d, want 421", rec.Code)
	}

	mw := AllowHosts([]string{"Example.COM", "www.example.com"}, nil)(okHandler)
	cases := []struct {
		host     string
		wantCode int
	}{
		{"example.com", http.StatusOK},
		{"EXAMPLE.COM", http.StatusOK},
		{"www.example.com", http.StatusOK},
		{"evil.com", http.StatusMisdirectedRequest},
		{"example.com.evil.com", http.StatusMisdirectedRequest},
		{"", http.StatusMisdirectedRequest},
	}

	for _, tc := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.Host = tc.host
		mw.ServeHTTP(rec, req)
		if rec.Code != tc.wantCode {
			t.Errorf("Host=%q status = %d, want %d", tc.host, rec.Code, tc.wantCode)
		}
	}

	// Custom unauthorized handler.
	customMW := AllowHosts([]string{"example.com"}, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	})(okHandler)
	recCustom := httptest.NewRecorder()
	reqCustom := httptest.NewRequest(http.MethodGet, "http://evil.com/", nil)
	customMW.ServeHTTP(recCustom, reqCustom)
	if recCustom.Code != http.StatusBadRequest {
		t.Fatalf("custom unauthorized status = %d, want 400", recCustom.Code)
	}
}

func TestRestrictByPrefix(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Empty prefix list fails closed.
	recEmpty := httptest.NewRecorder()
	reqEmpty := httptest.NewRequest(http.MethodGet, "/", nil)
	reqEmpty.RemoteAddr = "10.0.0.1:1234"
	RestrictByPrefix(nil, nil)(okHandler).ServeHTTP(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusForbidden {
		t.Fatalf("empty prefixes status = %d, want 403", recEmpty.Code)
	}

	mw := RestrictByPrefix([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("fd00::/8"),
	}, nil)(okHandler)

	for _, tc := range []struct {
		addr string
		want int
	}{
		{"10.42.1.5:8080", http.StatusOK},
		{"[fd12::1]:443", http.StatusOK},
		{"198.51.100.1:1234", http.StatusForbidden},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = tc.addr
		mw.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("addr=%q status=%d, want %d", tc.addr, rec.Code, tc.want)
		}
	}
}
