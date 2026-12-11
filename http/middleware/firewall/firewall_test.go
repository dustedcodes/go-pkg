package firewall

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"
)

func TestAllowPrefixes(t *testing.T) {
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
		{"[fe80::1%eth0]:443", http.StatusForbidden},
		{"", http.StatusForbidden},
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

func TestLimitRequestBody(t *testing.T) {
	handler := LimitRequestBody(5)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

	// Nil r.Body must not panic when read or closed after LimitRequestBody.
	recNilBody := httptest.NewRecorder()
	reqNilBody := &http.Request{Method: http.MethodGet}
	handler.ServeHTTP(recNilBody, reqNilBody)
	if recNilBody.Code != http.StatusOK {
		t.Fatalf("nil body status = %d, want 200", recNilBody.Code)
	}
}

func TestAllowHosts(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Empty or whitespace-only allowlist must fail closed with 421.
	emptyMW := mustAllowHosts(t, []string{"", "  "}, nil)(okHandler)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	emptyMW.ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("empty allowlist status = %d, want 421", rec.Code)
	}

	mw := mustAllowHosts(t, []string{"Example.COM", "www.example.com"}, nil)(okHandler)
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
	customMW := mustAllowHosts(t, []string{"example.com"}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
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
	LimitRequestBody(1024)(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("LimitRequestBody(nil) status = %d, want 404", rec.Code)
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
	mustAllowHosts(t, []string{"example.com"}, nil)(nil).ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusNotFound {
		t.Errorf("mustAllowHosts(t, nil) status = %d, want 404", rec3.Code)
	}
}

func TestAllowHostsPortMatching(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mw := mustAllowHosts(t, []string{"localhost", "admin.example.com:8443", "[::1]"}, nil)(okHandler)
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

func mustAllowHosts(t *testing.T, hosts []string, onDeny http.Handler) chain.Middleware {
	t.Helper()
	mw, err := AllowHosts(hosts, onDeny)
	if err != nil {
		t.Fatalf("AllowHosts(%q) failed: %v", hosts, err)
	}
	return mw
}

func TestAllowHostsInvalidEntry(t *testing.T) {
	called := false
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
	for _, bad := range []string{"https://example.com", "example.com/", "exa mple.com", "user@example.com", "example.com:99999", "example.com:"} {
		mw, err := AllowHosts([]string{"example.com", bad}, nil)
		if !errors.Is(err, ErrInvalidHost) {
			t.Fatalf("AllowHosts(%q) error = %v, want ErrInvalidHost", bad, err)
		}
		if want := "firewall: invalid allowed host at index 1"; err.Error() != want {
			t.Errorf("error = %q, want %q", err, want)
		}
		// The middleware returned with the error must still fail closed if the error is ignored.
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		mw(ok).ServeHTTP(rec, req)
		if called || rec.Code != http.StatusMisdirectedRequest {
			t.Errorf("AllowHosts(%q) middleware: called=%v status=%d, want denied with 421", bad, called, rec.Code)
		}
	}
}

func TestLimitRequestBodyContentLength(t *testing.T) {
	called := false
	handler := LimitRequestBody(5)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if _, err := io.ReadAll(r.Body); err != nil {
			if _, ok := errors.AsType[*http.MaxBytesError](err); !ok {
				t.Errorf("read error = %v, want *http.MaxBytesError", err)
			}
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	// A declared Content-Length over the limit is rejected before next runs.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("0123456789")))
	if rec.Code != http.StatusRequestEntityTooLarge || called {
		t.Fatalf("declared oversize: status=%d called=%v, want 413 without calling next", rec.Code, called)
	}

	// A body within the limit passes.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("01234")))
	if rec.Code != http.StatusOK {
		t.Fatalf("body at limit: status=%d, want 200", rec.Code)
	}

	// An undeclared (chunked) length is still capped while reading.
	called = false
	req := httptest.NewRequest(http.MethodPost, "/", struct{ io.Reader }{strings.NewReader("0123456789")})
	req.ContentLength = -1
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if !called || rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("chunked oversize: status=%d called=%v, want next to see the read error", rec.Code, called)
	}
}

func TestEmptyAllowlistIgnoresNilNext(t *testing.T) {
	rec := httptest.NewRecorder()
	AllowPrefixes(nil, nil)(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusForbidden {
		t.Errorf("AllowPrefixes(nil)(nil) status = %d, want 403", rec.Code)
	}
}
