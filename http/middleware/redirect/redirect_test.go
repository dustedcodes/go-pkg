package redirect

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/dustedcodes/go-pkg/http/middleware/proxy"
)

func TestTrailingSlashPreventsOpenRedirect(t *testing.T) {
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

func TestForceHTTPSAndHosts(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	httpsMW, err := ForceHTTPSFromTrusted(nil, "example.com")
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
	hostsFactory, err := HostsFromTrusted(nil, map[string]string{"www.example.com": "example.com"})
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

func TestForceHTTPSFromTrustedBlocksSpoofedForwardedProto(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	httpsMW, err := ForceHTTPSFromTrusted(trusted, "example.com")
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
	hostsFactory, err := HostsFromTrusted(trusted, map[string]string{"www.example.com": "example.com"})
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

func TestRedirectCaseInsensitiveMapCloneAndProxyComposition(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	// Calling ForceHTTPSFromTrusted with no usable hosts returns ErrNoHosts.
	if _, err := ForceHTTPSFromTrusted(trusted); !errors.Is(err, ErrNoHosts) {
		t.Fatalf("zero hosts err = %v, want ErrNoHosts", err)
	}
	if _, err := ForceHTTPSFromTrusted(trusted, "", "   "); !errors.Is(err, ErrNoHosts) {
		t.Fatalf("blank hosts err = %v, want ErrNoHosts", err)
	}

	// Case-insensitive ForceHTTPSFromTrusted.
	httpsFactory, err := ForceHTTPSFromTrusted(trusted, "example.com")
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
	hostsFactory, err := HostsFromTrusted(trusted, hostMap)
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

func TestHostsFromTrustedValidation(t *testing.T) {
	// Empty map -> ErrNoHosts.
	if _, err := HostsFromTrusted(nil, nil); !errors.Is(err, ErrNoHosts) {
		t.Fatalf("empty map err = %v, want ErrNoHosts", err)
	}
	// Invalid destinations (scheme, path, whitespace, empty) -> ErrInvalidHost.
	for _, bad := range []map[string]string{
		{"www.example.com": "https://example.com"},
		{"www.example.com": "example.com/path"},
		{"www.example.com": "evil.com bad"},
		{"www.example.com": ""},
		{"": "example.com"},
	} {
		if _, err := HostsFromTrusted(nil, bad); !errors.Is(err, ErrInvalidHost) {
			t.Errorf("bad map %v err = %v, want ErrInvalidHost", bad, err)
		}
	}
	// Self-redirect and multi-hop cycles -> ErrCycle.
	if _, err := HostsFromTrusted(nil, map[string]string{"example.com": "EXAMPLE.COM"}); !errors.Is(err, ErrCycle) {
		t.Errorf("self-redirect err = %v, want ErrCycle", err)
	}
	if _, err := HostsFromTrusted(nil, map[string]string{"a.example.com": "b.example.com", "b.example.com": "a.example.com"}); !errors.Is(err, ErrCycle) {
		t.Errorf("cycle err = %v, want ErrCycle", err)
	}
	// Case-colliding source keys with conflicting targets -> ErrInvalidHost.
	if _, err := HostsFromTrusted(nil, map[string]string{
		"WWW.example.com": "a.example.com",
		"www.example.com": "b.example.com",
	}); !errors.Is(err, ErrInvalidHost) {
		t.Errorf("conflicting case-colliding keys err = %v, want ErrInvalidHost", err)
	}
	// Destination host is normalized to lowercase.
	mwUpperDst, err := HostsFromTrusted(nil, map[string]string{"www.example.com": "Example.COM"})
	if err != nil {
		t.Fatalf("HostsFromTrusted uppercase dst: %v", err)
	}
	recUpper := httptest.NewRecorder()
	mwUpperDst(nil).ServeHTTP(recUpper, httptest.NewRequest(http.MethodGet, "https://www.example.com/p", nil))
	if got := recUpper.Header().Get("Location"); got != "https://example.com/p" {
		t.Errorf("Location = %q, want https://example.com/p", got)
	}
	// ForceHTTPSFromTrusted rejects invalid hosts (scheme, path, bad port, unclosed bracket, percent, non-ASCII).
	for _, badHost := range []string{
		"https://example.com",
		":8080",
		"[::1",
		"example.com:notaport",
		"example.com:99999",
		"example.com%2fevil.com",
		"example\u0085.com",
	} {
		if _, err := ForceHTTPSFromTrusted(nil, badHost); !errors.Is(err, ErrInvalidHost) {
			t.Errorf("ForceHTTPS invalid host %q err = %v, want ErrInvalidHost", badHost, err)
		}
	}
}

func TestNilNextFallsBackToNotFound(t *testing.T) {
	httpsMW, err := ForceHTTPSFromTrusted(nil, "example.com")
	if err != nil {
		t.Fatalf("ForceHTTPSFromTrusted: %v", err)
	}
	rec := httptest.NewRecorder()
	httpsMW(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://example.com/", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("ForceHTTPSFromTrusted(nil) status = %d, want 404", rec.Code)
	}

	rec2 := httptest.NewRecorder()
	TrailingSlash(nil).ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "http://example.com/about", nil))
	if rec2.Code != http.StatusNotFound {
		t.Errorf("TrailingSlash(nil) status = %d, want 404", rec2.Code)
	}

	hostsMW, err := HostsFromTrusted(nil, map[string]string{"www.example.com": "example.com"})
	if err != nil {
		t.Fatalf("HostsFromTrusted: %v", err)
	}
	rec3 := httptest.NewRecorder()
	hostsMW(nil).ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "https://example.com/", nil))
	if rec3.Code != http.StatusNotFound {
		t.Errorf("HostsFromTrusted(nil) status = %d, want 404", rec3.Code)
	}
}

func TestRedirectPortMatching(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	httpsMW, err := ForceHTTPSFromTrusted(nil, "example.com", "staging.example.com:8080")
	if err != nil {
		t.Fatalf("ForceHTTPSFromTrusted: %v", err)
	}
	for _, tc := range []struct {
		url, wantLocation string
	}{
		{"http://example.com:8080/a?b=1", "https://example.com/a?b=1"},
		{"http://example.com/a", "https://example.com/a"},
		{"http://staging.example.com:8080/a", "https://staging.example.com:8080/a"},
		{"http://staging.example.com/a", ""},
		{"http://staging.example.com:9090/a", ""},
		{"http://example.com.evil.com:8080/a", ""},
	} {
		rec := httptest.NewRecorder()
		httpsMW(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.url, nil))
		if got := rec.Header().Get("Location"); got != tc.wantLocation {
			t.Errorf("ForceHTTPS %s Location = %q, want %q", tc.url, got, tc.wantLocation)
		}
	}

	hostsMW, err := HostsFromTrusted(nil, map[string]string{"www.example.com": "example.com"})
	if err != nil {
		t.Fatalf("HostsFromTrusted: %v", err)
	}
	rec := httptest.NewRecorder()
	hostsMW(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://www.example.com:8443/p", nil))
	if got := rec.Header().Get("Location"); got != "https://example.com/p" {
		t.Errorf("HostsFromTrusted Location = %q, want https://example.com/p", got)
	}

	// A port-less source matching a ported destination would redirect forever.
	for _, cyclic := range []map[string]string{
		{"example.com": "example.com:8080"},
		{"a.example.com": "b.example.com:8080", "b.example.com": "a.example.com:9090"},
	} {
		if _, err := HostsFromTrusted(nil, cyclic); !errors.Is(err, ErrCycle) {
			t.Errorf("HostsFromTrusted(%v) err = %v, want ErrCycle", cyclic, err)
		}
	}
	// A ported source redirecting to its port-less host is not a cycle.
	if _, err := HostsFromTrusted(nil, map[string]string{"example.com:8080": "example.com"}); err != nil {
		t.Errorf("ported source to bare host err = %v, want nil", err)
	}
}

func TestErrorsIdentifyEntry(t *testing.T) {
	_, err := ForceHTTPSFromTrusted(nil, "example.com", "", "https://www.example.com")
	if want := "redirect: invalid host at index 2"; err == nil || err.Error() != want {
		t.Errorf("ForceHTTPSFromTrusted error = %v, want %q", err, want)
	}
	if _, err := ForceHTTPSFromTrusted(nil, "", "  "); !errors.Is(err, ErrNoHosts) {
		t.Errorf("blank hosts error = %v, want ErrNoHosts", err)
	}

	for _, tc := range []struct {
		hosts map[string]string
		want  string
	}{
		{map[string]string{"www.example.com": "example.com/x"}, `redirect: invalid host: redirect from "www.example.com"`},
		{map[string]string{"Example.com": "example.COM"}, `redirect: host map contains a redirect cycle: "Example.com" redirects to itself`},
		{map[string]string{"a.test": "b.test", "b.test": "a.test"}, `redirect: host map contains a redirect cycle: starting from "`},
	} {
		_, err := HostsFromTrusted(nil, tc.hosts)
		if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("HostsFromTrusted(%v) error = %v, want prefix %q", tc.hosts, err, tc.want)
		}
	}
}

func TestHostsFromTrustedFlattensChains(t *testing.T) {
	mw, err := HostsFromTrusted(nil, map[string]string{
		"a.example.com":   "b.example.com:8443",
		"b.example.com":   "c.example.com",
		"www.example.com": "c.example.com",
	})
	if err != nil {
		t.Fatalf("HostsFromTrusted failed: %v", err)
	}
	h := mw(nil)
	for host, want := range map[string]string{
		"a.example.com":      "http://c.example.com/p?q=1",
		"b.example.com:8443": "http://c.example.com/p?q=1",
		"www.example.com":    "http://c.example.com/p?q=1",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/p?q=1", nil)
		req.Host = host
		h.ServeHTTP(rec, req)
		if got := rec.Header().Get("Location"); got != want {
			t.Errorf("Host %q: Location = %q, want %q", host, got, want)
		}
	}
}

func TestAbsoluteURL(t *testing.T) {
	for _, tc := range []struct {
		name, method, target, want string
		rawPath                    string
	}{
		{"keeps path and query", http.MethodGet, "/a/b?x=1", "https://example.com/a/b?x=1", ""},
		{"asterisk form gets a leading slash", http.MethodOptions, "*", "https://example.com/%2A", ""},
		{"keeps escaped raw path", http.MethodGet, "/a%2Fb", "https://example.com/a%2Fb", ""},
		{"relative raw path gets a leading slash", http.MethodGet, "/", "https://example.com/a%2Fb", "a%2Fb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.target, nil)
			if tc.rawPath != "" {
				r.URL.Path, r.URL.RawPath = "a/b", tc.rawPath
			}
			if got := absoluteURL(r, httpsProto, "example.com"); got != tc.want {
				t.Errorf("absoluteURL() = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestAbsoluteRedirectsStayOnConfiguredHost pins that ForceHTTPSFromTrusted and
// HostsFromTrusted always emit absolute redirects to the configured host, so request paths
// starting with "//" or "/\" (which a browser would treat as protocol-relative in a relative
// Location) cannot redirect elsewhere and are kept, not dropped.
func TestAbsoluteRedirectsStayOnConfiguredHost(t *testing.T) {
	httpsMW, err := ForceHTTPSFromTrusted(nil, "example.com")
	if err != nil {
		t.Fatalf("ForceHTTPSFromTrusted failed: %v", err)
	}
	hostsMW, err := HostsFromTrusted(nil, map[string]string{"www.example.com": "example.com"})
	if err != nil {
		t.Fatalf("HostsFromTrusted failed: %v", err)
	}
	middlewares := []struct {
		name, scheme, host string
		handler            http.Handler
	}{
		{"ForceHTTPSFromTrusted", "https", "example.com", httpsMW(nil)},
		{"HostsFromTrusted", "http", "www.example.com", hostsMW(nil)},
	}

	for _, tc := range []struct {
		name, path, rawPath, wantPath string
	}{
		{"double slash", "//evil.com", "", "//evil.com"},
		{"double slash with path and query-like text", "//evil.com/x?y", "", "//evil.com/x%3Fy"},
		{"slash backslash", `/\evil.com`, "", "/%5Cevil.com"},
		{"double backslash without leading slash", `\\evil.com`, "", "/%5C%5Cevil.com"},
		{"host-like path without leading slash", "evil.com", "", "/evil.com"},
		{"escaped slashes", "/%2F%2Fevil.com", "", "/%252F%252Fevil.com"},
		{"double slash raw path", "///evil.com", "/%2F/evil.com", "/%2F/evil.com"},
		{"at sign", "/@evil.com", "", "/@evil.com"},
	} {
		for _, mw := range middlewares {
			t.Run(mw.name+"/"+tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodGet, "http://"+mw.host+"/", nil)
				req.URL.Path, req.URL.RawPath = tc.path, tc.rawPath
				rec := httptest.NewRecorder()
				mw.handler.ServeHTTP(rec, req)

				if rec.Code != http.StatusMovedPermanently {
					t.Fatalf("status = %d, want 301", rec.Code)
				}
				loc := rec.Header().Get("Location")
				if want := mw.scheme + "://example.com" + tc.wantPath; loc != want {
					t.Fatalf("Location = %q, want %q", loc, want)
				}
				u, err := url.Parse(loc)
				if err != nil {
					t.Fatalf("Location %q does not parse: %v", loc, err)
				}
				if u.Scheme != mw.scheme || u.Host != "example.com" {
					t.Fatalf("Location %q resolves to %s://%s, want %s://example.com", loc, u.Scheme, u.Host, mw.scheme)
				}
			})
		}
	}
}
