package redirect

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/dustedcodes/go-pkg/http/middleware/proxy"
)

func TestTrailingSlash_PreventsOpenRedirect(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := TrailingSlash(ok)

	// Normal trailing slash -> relative redirect without host injection.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://evil.com/blog/?page=2", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/blog?page=2" {
		t.Fatalf("Location = %q, want /blog?page=2", loc)
	}

	// Protocol-relative attack "//evil.com/" must not redirect to "//evil.com".
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "http://example.com//evil.com/", nil)
	h.ServeHTTP(rec2, req2)
	if loc := rec2.Header().Get("Location"); loc != "/evil.com" {
		t.Fatalf("Location = %q, want /evil.com", loc)
	}

	// Backslash attack "/\evil.com/" must not redirect to "/\evil.com".
	recBS := httptest.NewRecorder()
	reqBS := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqBS.URL.Path = `/\evil.com/`
	h.ServeHTTP(recBS, reqBS)
	if loc := recBS.Header().Get("Location"); loc != "/evil.com" {
		t.Fatalf("backslash Location = %q, want /evil.com", loc)
	}

	// Encoded %2F in RawPath is preserved when stripping trailing slash.
	recEnc := httptest.NewRecorder()
	reqEnc := httptest.NewRequest(http.MethodGet, "http://example.com/items/a%2Fb/?x=1", nil)
	h.ServeHTTP(recEnc, reqEnc)
	if loc := recEnc.Header().Get("Location"); loc != "/items/a%2Fb?x=1" {
		t.Fatalf("encoded RawPath Location = %q, want /items/a%%2Fb?x=1", loc)
	}

	// POST preserves method via 308 Permanent Redirect.
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodPost, "http://example.com/submit/", nil)
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusPermanentRedirect {
		t.Fatalf("POST status = %d, want 308", rec3.Code)
	}
}

func TestForceHTTPS_AndHosts(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	httpsMW, err := ForceHTTPSFromTrusted(true, nil, "example.com")
	if err != nil {
		t.Fatalf("ForceHTTPSFromTrusted failed: %v", err)
	}
	h := httpsMW(ok)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/login?next=/app", nil)
	// Crafted RequestURI with @evil.com must not cause open redirect.
	req.RequestURI = "@evil.com/login"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "https://example.com/login?next=/app" {
		t.Fatalf("Location = %q", loc)
	}

	// HostsFromTrusted redirect does not mutate r.Host and redirects cleanly.
	hostsFactory, err := HostsFromTrusted(true, nil, map[string]string{"www.example.com": "example.com"})
	if err != nil {
		t.Fatalf("HostsFromTrusted failed: %v", err)
	}
	hostsMW := hostsFactory(ok)
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "https://www.example.com/about", nil)
	hostsMW.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", rec2.Code)
	}
	if loc := rec2.Header().Get("Location"); loc != "https://example.com/about" {
		t.Fatalf("Location = %q", loc)
	}
}

func TestForceHTTPSFromTrusted_BlocksSpoofedForwardedProto(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	httpsMW, err := ForceHTTPSFromTrusted(true, trusted, "example.com")
	if err != nil {
		t.Fatalf("ForceHTTPSFromTrusted failed: %v", err)
	}
	h := httpsMW(ok)

	// Untrusted client sends spoofed X-Forwarded-Proto: https -> must STILL redirect to HTTPS.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/secret", nil)
	req.RemoteAddr = "198.51.100.9:54321"
	req.Header.Set("X-Forwarded-Proto", "https")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("untrusted peer bypassed ForceHTTPS: status=%d, want 301", rec.Code)
	}

	// Trusted proxy sends X-Forwarded-Proto: https -> allowed through.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "http://example.com/secret", nil)
	req2.RemoteAddr = "10.0.0.5:443"
	req2.Header.Set("X-Forwarded-Proto", "https")
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("trusted proxy was redirected: status=%d, want 200", rec2.Code)
	}

	// HostsFromTrusted ignores spoofed X-Forwarded-Proto from untrusted peer.
	hostsFactory, err := HostsFromTrusted(true, trusted, map[string]string{"www.example.com": "example.com"})
	if err != nil {
		t.Fatalf("HostsFromTrusted failed: %v", err)
	}
	hostsMW := hostsFactory(ok)
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "http://www.example.com/page", nil)
	req3.RemoteAddr = "198.51.100.9:54321"
	req3.Header.Set("X-Forwarded-Proto", "https")
	hostsMW.ServeHTTP(rec3, req3)
	if loc := rec3.Header().Get("Location"); loc != "http://example.com/page" {
		t.Fatalf("HostsFromTrusted trusted spoofed proto: Location=%q", loc)
	}
}

func TestRedirect_CaseInsensitiveMapCloneAndProxyComposition(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	// Enabled with no usable hosts returns ErrNoAllowedHosts; disabled returns pass-through.
	if _, err := ForceHTTPSFromTrusted(true, trusted); !errors.Is(err, ErrNoAllowedHosts) {
		t.Fatalf("zero hosts err = %v, want ErrNoAllowedHosts", err)
	}
	if _, err := ForceHTTPSFromTrusted(true, trusted, "", "   "); !errors.Is(err, ErrNoAllowedHosts) {
		t.Fatalf("blank hosts err = %v, want ErrNoAllowedHosts", err)
	}
	if disabledMW, err := ForceHTTPSFromTrusted(false, trusted); err != nil || disabledMW == nil {
		t.Fatalf("disabled ForceHTTPSFromTrusted nonNil=%t err=%v", disabledMW != nil, err)
	}

	// Case-insensitive ForceHTTPSFromTrusted.
	httpsFactory, err := ForceHTTPSFromTrusted(true, trusted, "example.com")
	if err != nil {
		t.Fatalf("ForceHTTPSFromTrusted failed: %v", err)
	}
	httpsMW := httpsFactory(ok)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://EXAMPLE.COM/login", nil)
	req.RemoteAddr = "198.51.100.9:1234"
	httpsMW.ServeHTTP(rec, req)
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "https://example.com/login" {
		t.Fatalf("uppercase Host bypassed ForceHTTPS: code=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// Proxy middleware BEFORE redirect.ForceHTTPSFromTrusted must not loop.
	composed := proxy.ForwardedHeadersFromTrusted(trusted, 1)(httpsMW)
	recLoop := httptest.NewRecorder()
	reqLoop := httptest.NewRequest(http.MethodGet, "http://example.com/app", nil)
	reqLoop.RemoteAddr = "10.0.0.5:443"
	reqLoop.Header.Set("X-Forwarded-For", "203.0.113.10")
	reqLoop.Header.Set("X-Forwarded-Proto", "https")
	composed.ServeHTTP(recLoop, reqLoop)
	if recLoop.Code != http.StatusOK {
		t.Fatalf("proxy->ForceHTTPSFromTrusted looped: code=%d loc=%q", recLoop.Code, recLoop.Header().Get("Location"))
	}

	// HostsFromTrusted clones caller map and matches case-insensitively while preserving https after proxy middleware.
	hostMap := map[string]string{"WWW.Example.com": "example.com"}
	hostsFactory, err := HostsFromTrusted(true, trusted, hostMap)
	if err != nil {
		t.Fatalf("HostsFromTrusted failed: %v", err)
	}
	hostsMW := proxy.ForwardedHeadersFromTrusted(trusted, 1)(hostsFactory(ok))
	hostMap["www.example.com"] = "evil.com"
	delete(hostMap, "WWW.Example.com")

	recHost := httptest.NewRecorder()
	reqHost := httptest.NewRequest(http.MethodGet, "http://WWW.EXAMPLE.COM/docs", nil)
	reqHost.RemoteAddr = "10.0.0.5:443"
	reqHost.Header.Set("X-Forwarded-For", "203.0.113.10")
	reqHost.Header.Set("X-Forwarded-Proto", "https")
	hostsMW.ServeHTTP(recHost, reqHost)
	if recHost.Code != http.StatusMovedPermanently || recHost.Header().Get("Location") != "https://example.com/docs" {
		t.Fatalf("HostsFromTrusted composition failed: code=%d loc=%q", recHost.Code, recHost.Header().Get("Location"))
	}
}

func TestHostsFromTrusted_Validation(t *testing.T) {
	// Disabled returns pass-through and nil error even with empty map.
	if mw, err := HostsFromTrusted(false, nil, nil); err != nil || mw == nil {
		t.Fatalf("disabled HostsFromTrusted nonNil=%t err=%v", mw != nil, err)
	}
	// Empty map when enabled -> ErrNoAllowedHosts.
	if _, err := HostsFromTrusted(true, nil, nil); !errors.Is(err, ErrNoAllowedHosts) {
		t.Fatalf("empty map err = %v, want ErrNoAllowedHosts", err)
	}
	// Invalid destinations (scheme, path, whitespace, empty) -> ErrInvalidRedirectHost.
	for _, bad := range []map[string]string{
		{"www.example.com": "https://example.com"},
		{"www.example.com": "example.com/path"},
		{"www.example.com": "evil.com bad"},
		{"www.example.com": ""},
		{"": "example.com"},
	} {
		if _, err := HostsFromTrusted(true, nil, bad); !errors.Is(err, ErrInvalidRedirectHost) {
			t.Errorf("bad map %v err = %v, want ErrInvalidRedirectHost", bad, err)
		}
	}
	// Self-redirect and multi-hop cycles -> ErrRedirectCycle.
	if _, err := HostsFromTrusted(true, nil, map[string]string{"example.com": "EXAMPLE.COM"}); !errors.Is(err, ErrRedirectCycle) {
		t.Errorf("self-redirect err = %v, want ErrRedirectCycle", err)
	}
	if _, err := HostsFromTrusted(true, nil, map[string]string{"a.example.com": "b.example.com", "b.example.com": "a.example.com"}); !errors.Is(err, ErrRedirectCycle) {
		t.Errorf("cycle err = %v, want ErrRedirectCycle", err)
	}
	// ForceHTTPSFromTrusted rejects invalid host with scheme/path.
	if _, err := ForceHTTPSFromTrusted(true, nil, "https://example.com"); !errors.Is(err, ErrInvalidRedirectHost) {
		t.Errorf("ForceHTTPS invalid host err = %v, want ErrInvalidRedirectHost", err)
	}
}
