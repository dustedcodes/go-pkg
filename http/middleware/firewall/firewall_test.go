package firewall

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestAllowPrefixes_IPv4IPv6CIDRAndFailClosed(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Empty prefix list fails closed with 403.
	recEmpty := httptest.NewRecorder()
	reqEmpty := httptest.NewRequest(http.MethodGet, "/", nil)
	reqEmpty.RemoteAddr = "10.0.0.1:1234"
	AllowPrefixes(nil, nil)(okHandler).ServeHTTP(recEmpty, reqEmpty)
	if recEmpty.Code != http.StatusForbidden {
		t.Fatalf("empty prefixes status = %d, want 403", recEmpty.Code)
	}

	mw := AllowPrefixes([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("::ffff:127.0.0.0/104"),
		netip.MustParsePrefix("fd00::/8"),
		netip.MustParsePrefix("2001:db8::1/128"),
	}, nil)(okHandler)

	for _, tc := range []struct {
		addr string
		want int
	}{
		{"10.42.1.5:8080", http.StatusOK},
		{"127.0.0.1:12345", http.StatusOK},
		{"[::ffff:127.0.0.1]:12345", http.StatusOK},
		{"[fd12::1]:443", http.StatusOK},
		{"[fd12::1]", http.StatusOK},
		{"[2001:db8::1]:443", http.StatusOK},
		{"2001:db8::1", http.StatusOK},
		{"198.51.100.1:1234", http.StatusForbidden},
		{"not-an-ip", http.StatusForbidden},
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

	// Nil r.Body must not panic when read or closed after LimitRequestSize.
	recNilBody := httptest.NewRecorder()
	reqNilBody := &http.Request{Method: http.MethodGet}
	handler.ServeHTTP(recNilBody, reqNilBody)
	if recNilBody.Code != http.StatusOK {
		t.Fatalf("nil body status = %d, want 200", recNilBody.Code)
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
	customMW := AllowHosts([]string{"example.com"}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))(okHandler)
	recCustom := httptest.NewRecorder()
	reqCustom := httptest.NewRequest(http.MethodGet, "http://evil.com/", nil)
	customMW.ServeHTTP(recCustom, reqCustom)
	if recCustom.Code != http.StatusBadRequest {
		t.Fatalf("custom unauthorized status = %d, want 400", recCustom.Code)
	}
}

func TestNilNextFallsBackToNotFound(t *testing.T) {
	rec := httptest.NewRecorder()
	LimitRequestSize(1024)(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("LimitRequestSize(nil) status = %d, want 404", rec.Code)
	}

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.RemoteAddr = "10.0.0.1:1234"
	AllowPrefixes([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, nil)(nil).ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusNotFound {
		t.Errorf("AllowPrefixes(nil) status = %d, want 404", rec2.Code)
	}

	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	AllowHosts([]string{"example.com"}, nil)(nil).ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusNotFound {
		t.Errorf("AllowHosts(nil) status = %d, want 404", rec3.Code)
	}
}

func TestAllowHosts_PortMatching(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mw := AllowHosts([]string{"localhost", "admin.example.com:8443", "[::1]"}, nil)(okHandler)
	for _, tc := range []struct {
		host     string
		wantCode int
	}{
		{"localhost", http.StatusOK},
		{"localhost:8080", http.StatusOK},
		{"LOCALHOST:3000", http.StatusOK},
		{"admin.example.com:8443", http.StatusOK},
		{"admin.example.com", http.StatusMisdirectedRequest},
		{"admin.example.com:443", http.StatusMisdirectedRequest},
		{"[::1]:8080", http.StatusOK},
		{"localhost.evil.com:8080", http.StatusMisdirectedRequest},
		{"evil.com:8080", http.StatusMisdirectedRequest},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = tc.host
		mw.ServeHTTP(rec, req)
		if rec.Code != tc.wantCode {
			t.Errorf("Host=%q status = %d, want %d", tc.host, rec.Code, tc.wantCode)
		}
	}
}
