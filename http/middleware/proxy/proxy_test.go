package proxy

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"
)

func TestForwardedHeadersMultiHeaderXFF(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	var gotRemoteAddr, gotScheme string
	h := ForwardedHeadersFromTrusted(trusted, 1)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRemoteAddr = r.RemoteAddr
		gotScheme = r.URL.Scheme
		w.WriteHeader(http.StatusOK)
	}))

	// Attacker injects a first X-Forwarded-For header; trusted proxy appends a second header with true client IP.
	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = "10.0.0.1:443"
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

func TestRealIPFromTrustedMalformedPrimary(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	var gotRemoteAddr string
	h := RealIPFromTrusted(trusted, "X-Real-IP", "CF-Connecting-IP")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRemoteAddr = r.RemoteAddr
		w.WriteHeader(http.StatusOK)
	}))

	// Malformed primary header must NOT fall through to lower-priority spoofable header.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.0.2.1:9999"
	req.Header.Set("X-Real-IP", "not-an-ip")
	req.Header.Set("CF-Connecting-IP", "2001:db8::1")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if gotRemoteAddr != "192.0.2.1:9999" {
		t.Errorf("RemoteAddr = %q, want unchanged peer 192.0.2.1:9999", gotRemoteAddr)
	}

	// Absent primary header uses secondary header and normalizes host:port/bracketed IPv6.
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.RemoteAddr = "192.0.2.1:9999"
	req2.Header.Set("CF-Connecting-IP", "[2001:db8::1]:443")
	h.ServeHTTP(httptest.NewRecorder(), req2)
	if gotRemoteAddr != "2001:db8::1" {
		t.Errorf("RemoteAddr = %q, want 2001:db8::1", gotRemoteAddr)
	}
}

func TestForwardedHeadersProxyCount(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("::ffff:10.0.0.0/104")}
	var gotRemoteAddr string
	h := ForwardedHeadersFromTrusted(trusted, 2)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRemoteAddr = r.RemoteAddr
		w.WriteHeader(http.StatusOK)
	}))

	// Two trusted proxies in chain: outer proxy 10.0.0.2 -> inner proxy 10.0.0.1.
	reqTwoHops := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqTwoHops.RemoteAddr = "10.0.0.1:443"
	reqTwoHops.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.50:12345, 10.0.0.2:443")
	h.ServeHTTP(httptest.NewRecorder(), reqTwoHops)
	if gotRemoteAddr != "203.0.113.50" {
		t.Errorf("two-hop RemoteAddr = %q, want 203.0.113.50", gotRemoteAddr)
	}

	// Only 1 proxy traversed while attacker prepended 6.6.6.6: must NOT skip untrusted 203.0.113.50.
	reqSpoof := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqSpoof.RemoteAddr = "10.0.0.1:443"
	reqSpoof.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.50")
	h.ServeHTTP(httptest.NewRecorder(), reqSpoof)
	if gotRemoteAddr != "203.0.113.50" {
		t.Errorf("spoofed single-hop RemoteAddr = %q, want 203.0.113.50", gotRemoteAddr)
	}
}

func TestTrustedProxyCIDRs(t *testing.T) {
	trusted := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("fd00::/8"),
	}

	var gotAddr, gotScheme string
	capture := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAddr = r.RemoteAddr
		gotScheme = r.URL.Scheme
		w.WriteHeader(http.StatusOK)
	})

	fwdMW := ForwardedHeadersFromTrusted(trusted, 1)(capture)

	// Untrusted peer attempting to spoof X-Forwarded-For and X-Forwarded-Proto.
	reqUntrusted := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqUntrusted.RemoteAddr = "198.51.100.7:12345"
	reqUntrusted.Header.Set("X-Forwarded-For", "127.0.0.1")
	reqUntrusted.Header.Set("X-Forwarded-Proto", "https")
	fwdMW.ServeHTTP(httptest.NewRecorder(), reqUntrusted)
	if gotAddr != "198.51.100.7:12345" || gotScheme != "http" {
		t.Fatalf("untrusted peer was trusted: addr=%q scheme=%q", gotAddr, gotScheme)
	}

	// Trusted IPv4 proxy in 10.0.0.0/8.
	reqTrustedV4 := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqTrustedV4.RemoteAddr = "10.1.2.3:443"
	reqTrustedV4.Header.Set("X-Forwarded-For", "203.0.113.99")
	reqTrustedV4.Header.Set("X-Forwarded-Proto", "https")
	fwdMW.ServeHTTP(httptest.NewRecorder(), reqTrustedV4)
	if gotAddr != "203.0.113.99" || gotScheme != "https" {
		t.Fatalf("trusted IPv4 proxy not honored: addr=%q scheme=%q", gotAddr, gotScheme)
	}

	// Trusted IPv6 proxy in fd00::/8 with RealIPFromTrusted.
	realIPMW := RealIPFromTrusted(trusted, "X-Real-IP")(capture)
	reqTrustedV6 := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqTrustedV6.RemoteAddr = "[fd12:3456::1]:8080"
	reqTrustedV6.Header.Set("X-Real-IP", "203.0.113.77")
	realIPMW.ServeHTTP(httptest.NewRecorder(), reqTrustedV6)
	if gotAddr != "203.0.113.77" {
		t.Fatalf("trusted IPv6 proxy not honored: addr=%q", gotAddr)
	}

	// Untrusted peer with RealIPFromTrusted is ignored.
	reqUntrustedReal := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqUntrustedReal.RemoteAddr = "198.51.100.8:5555"
	reqUntrustedReal.Header.Set("X-Real-IP", "127.0.0.1")
	realIPMW.ServeHTTP(httptest.NewRecorder(), reqUntrustedReal)
	if gotAddr != "198.51.100.8:5555" {
		t.Fatalf("untrusted peer X-Real-IP was honored: addr=%q", gotAddr)
	}
}

func TestPeerAddrFromContextAndParseTrustedProxies(t *testing.T) {
	trusted, err := ParseTrustedProxies("10.0.0.0/8", "127.0.0.1", "::1")
	if err != nil {
		t.Fatalf("ParseTrustedProxies failed: %v", err)
	}
	if len(trusted) != 3 {
		t.Fatalf("len(trusted) = %d, want 3", len(trusted))
	}
	if _, err := ParseTrustedProxies(""); err == nil {
		t.Fatal("expected error for empty trusted proxy entry")
	}
	if _, err := ParseTrustedProxies("not-an-ip"); err == nil {
		t.Fatal("expected error for invalid IP")
	}
	if _, err := ParseTrustedProxies("10.0.0.0/99"); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}

	var gotPeer netip.AddrPort
	var gotOK bool
	var gotRemote string
	h := ForwardedHeadersFromTrusted(trusted, 1)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPeer, gotOK = PeerAddrFromContext(r.Context())
		gotRemote = r.RemoteAddr
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	req.RemoteAddr = "10.1.2.3:443"
	req.Header.Set("X-Forwarded-For", "203.0.113.55")
	h.ServeHTTP(httptest.NewRecorder(), req)

	if want := netip.MustParseAddrPort("10.1.2.3:443"); !gotOK || gotPeer != want {
		t.Fatalf("PeerAddrFromContext = (%v, %v), want (%v, true)", gotPeer, gotOK, want)
	}
	if gotRemote != "203.0.113.55" {
		t.Fatalf("RemoteAddr = %q, want 203.0.113.55", gotRemote)
	}
}

func TestParseTrustedProxiesErrors(t *testing.T) {
	for name, tc := range map[string]struct{ entry, reason string }{
		"empty":        {"  ", "empty entry"},
		"invalid IP":   {"not-an-ip-secret", "invalid IP address"},
		"invalid CIDR": {"10.0.0.0/99", "invalid CIDR prefix"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseTrustedProxies("10.0.0.0/8", tc.entry)
			if !errors.Is(err, ErrInvalidPrefix) {
				t.Fatalf("ParseTrustedProxies() error = %v, want ErrInvalidPrefix", err)
			}
			want := "proxy: invalid trusted proxy entry at index 1: " + tc.reason
			if err.Error() != want {
				t.Errorf("error = %q, want %q", err, want)
			}
			if strings.Contains(err.Error(), "secret") {
				t.Errorf("error %q echoes the raw entry", err)
			}
		})
	}
}

func TestForwardedHeadersClampsProxyCount(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, count := range []int{0, -1} {
		var gotAddr, gotScheme string
		h := ForwardedHeadersFromTrusted(trusted, count)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			gotAddr = r.RemoteAddr
			gotScheme = r.URL.Scheme
		}))
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.RemoteAddr = "10.0.0.1:443"
		req.Header.Set("X-Forwarded-For", "203.0.113.5, 10.0.0.2")
		req.Header.Set("X-Forwarded-Proto", "https")
		h.ServeHTTP(httptest.NewRecorder(), req)
		// Behaves like proxyCount 1: the immediate peer's entry is used, nothing skipped.
		if gotAddr != "10.0.0.2" || gotScheme != "https" {
			t.Errorf("proxyCount %d: addr=%q scheme=%q, want 10.0.0.2 https", count, gotAddr, gotScheme)
		}
	}
}

func TestIsHTTPSMappedPrefix(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("::ffff:10.0.0.0/104")}
	for _, remote := range []string{"10.0.0.5:443", "[::ffff:10.0.0.5]:443"} {
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.RemoteAddr = remote
		req.Header.Set("X-Forwarded-Proto", "https")
		if !IsHTTPS(req, trusted) {
			t.Errorf("IsHTTPS(%s) with ::ffff:10.0.0.0/104 = false, want true", remote)
		}
		if !IsTrustedRequest(req, trusted) {
			t.Errorf("IsTrustedRequest(%s) with ::ffff:10.0.0.0/104 = false, want true", remote)
		}
	}
	if IsTrustedRequest(nil, trusted) || IsHTTPS(nil, trusted) {
		t.Error("nil request must fail closed")
	}
}

func TestSharedTrustHelpers(t *testing.T) {
	trusted, err := ParseTrustedProxies("10.0.0.0/8", "fd00::/8")
	if err != nil {
		t.Fatalf("ParseTrustedProxies failed: %v", err)
	}

	// isTrustedPeer handles bare IP, host:port, bracketed IPv6, and fails closed when empty.
	if isTrustedPeer("10.0.0.1:443", nil) {
		t.Error("expected empty trustedProxies to fail closed")
	}
	for _, addr := range []string{"10.1.2.3", "10.1.2.3:443", "fd12::1", "[fd12::1]", "[fd12::1]:8443"} {
		if !isTrustedPeer(addr, trusted) {
			t.Errorf("isTrustedPeer(%q) = false, want true", addr)
		}
	}
	if isTrustedPeer("198.51.100.1:443", trusted) {
		t.Error("untrusted IPv4 should return false")
	}

	// IsHTTPS honors direct TLS (even with empty Proto) and trusted X-Forwarded-Proto, rejecting spoofed proto.
	reqTLS := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqTLS.Proto = ""
	reqTLS.TLS = &tls.ConnectionState{}
	if !IsHTTPS(reqTLS, nil) {
		t.Error("direct TLS request must be detected as HTTPS even when Proto is empty")
	}

	// isTrustedPeer normalizes IPv4-mapped IPv6 CIDR prefixes.
	if !isTrustedPeer("10.1.2.3:443", []netip.Prefix{netip.MustParsePrefix("::ffff:10.0.0.0/104")}) {
		t.Error("isTrustedPeer should match IPv4 against ::ffff:10.0.0.0/104 prefix")
	}

	reqSpoof := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqSpoof.RemoteAddr = "198.51.100.5:1234"
	reqSpoof.Header.Set("X-Forwarded-Proto", "https")
	if IsHTTPS(reqSpoof, trusted) {
		t.Error("spoofed X-Forwarded-Proto from untrusted peer must return false")
	}

	reqTrusted := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqTrusted.RemoteAddr = "10.0.0.5:443"
	reqTrusted.Header.Add("X-Forwarded-Proto", "http")
	reqTrusted.Header.Add("X-Forwarded-Proto", "https")
	if !IsHTTPS(reqTrusted, trusted) {
		t.Error("trusted proxy last X-Forwarded-Proto: https must return true")
	}

	reqSpoofedLead := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqSpoofedLead.RemoteAddr = "10.0.0.5:443"
	reqSpoofedLead.Header.Set("X-Forwarded-Proto", "https, http")
	if IsHTTPS(reqSpoofedLead, trusted) {
		t.Error("trusted proxy with trailing X-Forwarded-Proto: http must return false")
	}

	// clientIPFromXFF walks right-to-left skipping trusted proxies and normalizes host:port/IPv6.
	gotIP := clientIPFromXFF([]string{"1.2.3.4", "203.0.113.42:5555, 10.0.0.2:443"}, trusted)
	if gotIP != netip.MustParseAddr("203.0.113.42") {
		t.Errorf("clientIPFromXFF = %v, want 203.0.113.42", gotIP)
	}
	if got := clientIPFromXFF([]string{"[2001:db8::1]:8080"}, trusted); got != netip.MustParseAddr("2001:db8::1") {
		t.Errorf("clientIPFromXFF bracketed IPv6 = %v, want 2001:db8::1", got)
	}
	if gotAllTrusted := clientIPFromXFF([]string{"10.0.0.1, 10.0.0.2"}, trusted); gotAllTrusted != netip.MustParseAddr("10.0.0.1") {
		t.Errorf("clientIPFromXFF all trusted = %v, want 10.0.0.1", gotAllTrusted)
	}
	if gotEmpty := clientIPFromXFF(nil, trusted); gotEmpty.IsValid() {
		t.Errorf("clientIPFromXFF empty = %v, want invalid", gotEmpty)
	}
	if gotBad := clientIPFromXFF([]string{"unknown, 10.0.0.2"}, trusted); gotBad.IsValid() {
		t.Errorf("clientIPFromXFF malformed = %v, want invalid", gotBad)
	}

	// RealIPFromTrusted resists leftmost X-Forwarded-For spoofing across multiple headers.
	var gotRealIP string
	mw := RealIPFromTrusted(trusted, "X-Forwarded-For")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRealIP = r.RemoteAddr
		w.WriteHeader(http.StatusOK)
	}))
	reqXFF := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
	reqXFF.RemoteAddr = "10.0.0.5:443"
	reqXFF.Header.Add("X-Forwarded-For", "6.6.6.6")
	reqXFF.Header.Add("X-Forwarded-For", "203.0.113.9, 10.0.0.2")
	mw.ServeHTTP(httptest.NewRecorder(), reqXFF)
	if gotRealIP != "203.0.113.9" {
		t.Errorf("RealIPFromTrusted XFF = %q, want 203.0.113.9", gotRealIP)
	}
}

func FuzzProxyParsers(f *testing.F) {
	f.Add("10.0.0.1:443", "10.0.0.0/8", "1.2.3.4, 203.0.113.9, 10.0.0.2")
	f.Add("[fd12::1]:8443", "fd00::/8", "2001:db8::1, fd12::1")
	f.Add("[::1]", "::1", "")
	f.Add("garbage", "not-a-cidr", ",,,")

	f.Fuzz(func(_ *testing.T, remoteAddr, entry, xff string) {
		prefixes, err := ParseTrustedProxies(entry)
		if err == nil {
			_ = isTrustedPeer(remoteAddr, prefixes)
			_ = clientIPFromXFF([]string{xff}, prefixes)
		}
		_ = isTrustedPeer(remoteAddr, nil)
		_ = clientIPFromXFF([]string{xff}, nil)
	})
}

func TestPeerAddr(t *testing.T) {
	if PeerAddr(nil).Addr().IsValid() {
		t.Error("PeerAddr(nil) must be invalid")
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	cases := map[string]netip.AddrPort{
		"192.0.2.7:1234":        netip.MustParseAddrPort("192.0.2.7:1234"),
		"[2001:db8::1]:443":     netip.MustParseAddrPort("[2001:db8::1]:443"),
		"[::ffff:192.0.2.9]:80": netip.MustParseAddrPort("192.0.2.9:80"),
		"192.0.2.8":             netip.MustParseAddrPort("192.0.2.8:0"),
		"@":                     {},
		"":                      {},
	}
	for remote, want := range cases {
		r.RemoteAddr = remote
		if got := PeerAddr(r); got != want {
			t.Errorf("PeerAddr(%q) = %v, want %v", remote, got, want)
		}
	}
	if _, ok := PeerAddrFromContext(nil); ok { //nolint:staticcheck // nil context is the case under test.
		t.Error("PeerAddrFromContext(nil) must report false")
	}
	if _, ok := PeerAddrFromContext(r.Context()); ok {
		t.Error("PeerAddrFromContext without proxy middleware must report false")
	}
}

func TestStripHeaders(t *testing.T) {
	t.Run("strips canonicalized headers and preserves caller request and other headers", func(t *testing.T) {
		var gotForwarded, gotXFH, gotXFF, gotProto, gotCF, gotCustom []string
		names := []string{"forwarded", "  x-forwarded-host ", "", "   ", "Forwarded"}
		mw := StripHeaders(names...)
		// Mutating the caller slice after construction must not affect the middleware.
		names[0] = "CF-Connecting-IP"

		h := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotForwarded = r.Header.Values("Forwarded")
			gotXFH = r.Header.Values("X-Forwarded-Host")
			gotXFF = r.Header.Values("X-Forwarded-For")
			gotProto = r.Header.Values("X-Forwarded-Proto")
			gotCF = r.Header.Values("CF-Connecting-IP")
			gotCustom = r.Header.Values("X-Custom")
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.Header.Add("Forwarded", "for=1.2.3.4;proto=https")
		req.Header.Add("Forwarded", "for=5.6.7.8;host=evil.com")
		req.Header.Set("X-Forwarded-Host", "evil.com")
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("CF-Connecting-IP", "203.0.113.9")
		req.Header.Set("X-Custom", "keep")

		h.ServeHTTP(httptest.NewRecorder(), req)

		if len(gotForwarded) != 0 {
			t.Errorf("Forwarded = %v, want stripped", gotForwarded)
		}
		if len(gotXFH) != 0 {
			t.Errorf("X-Forwarded-Host = %v, want stripped", gotXFH)
		}
		if len(gotXFF) != 1 || gotXFF[0] != "203.0.113.9" {
			t.Errorf("X-Forwarded-For = %v, want [203.0.113.9]", gotXFF)
		}
		if len(gotProto) != 1 || gotProto[0] != "https" {
			t.Errorf("X-Forwarded-Proto = %v, want [https]", gotProto)
		}
		if len(gotCF) != 1 || gotCF[0] != "203.0.113.9" {
			t.Errorf("CF-Connecting-IP = %v, want [203.0.113.9]", gotCF)
		}
		if len(gotCustom) != 1 || gotCustom[0] != "keep" {
			t.Errorf("X-Custom = %v, want [keep]", gotCustom)
		}
		// Caller-owned request headers must not be mutated.
		if len(req.Header.Values("Forwarded")) != 2 || req.Header.Get("X-Forwarded-Host") != "evil.com" {
			t.Errorf("caller req.Header was mutated: Forwarded=%v X-Forwarded-Host=%q",
				req.Header.Values("Forwarded"), req.Header.Get("X-Forwarded-Host"))
		}
	})

	t.Run("fast path when no target headers are present", func(t *testing.T) {
		var gotReq *http.Request
		h := StripHeaders("Forwarded", "X-Forwarded-Host")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotReq = r
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		h.ServeHTTP(httptest.NewRecorder(), req)

		if gotReq != req {
			t.Error("expected request pointer to pass through unchanged when no target headers are present")
		}
		if gotReq.Header.Get("X-Forwarded-For") != "203.0.113.9" {
			t.Errorf("X-Forwarded-For = %q, want 203.0.113.9", gotReq.Header.Get("X-Forwarded-For"))
		}
	})

	t.Run("blocks spoofed Forwarded and X-Forwarded-Host before ForwardedHeadersFromTrusted and IsHTTPS", func(t *testing.T) {
		trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

		var gotRemote, gotScheme, gotURLHost string
		var gotHTTPS bool
		h := chain.Compose(
			StripHeaders("Forwarded", "X-Forwarded-Host"),
			ForwardedHeadersFromTrusted(trusted, 2),
		)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotRemote = r.RemoteAddr
			gotScheme = r.URL.Scheme
			gotURLHost = r.URL.Host
			gotHTTPS = IsHTTPS(r, trusted)
			w.WriteHeader(http.StatusOK)
		}))

		// Attacker smuggles Forwarded proto=https and X-Forwarded-Host past proxies that only manage XFF/XFP.
		reqHTTP := httptest.NewRequest(http.MethodGet, "http://app.example.com/login", nil)
		reqHTTP.RemoteAddr = "10.0.0.1:443"
		reqHTTP.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.2")
		reqHTTP.Header.Set("X-Forwarded-Proto", "http")
		reqHTTP.Header.Set("Forwarded", "for=1.2.3.4;host=evil.com;proto=https")
		reqHTTP.Header.Set("X-Forwarded-Host", "evil.com")
		h.ServeHTTP(httptest.NewRecorder(), reqHTTP)

		if gotRemote != "203.0.113.9" {
			t.Errorf("RemoteAddr = %q, want 203.0.113.9", gotRemote)
		}
		if gotScheme != "http" {
			t.Errorf("URL.Scheme = %q, want http", gotScheme)
		}
		if gotURLHost != "app.example.com" {
			t.Errorf("URL.Host = %q, want app.example.com", gotURLHost)
		}
		if gotHTTPS {
			t.Error("IsHTTPS = true, want false when spoofed Forwarded proto=https is stripped")
		}

		// Attacker smuggles Forwarded proto=http over a real HTTPS request.
		reqHTTPS := httptest.NewRequest(http.MethodGet, "http://app.example.com/login", nil)
		reqHTTPS.RemoteAddr = "10.0.0.1:443"
		reqHTTPS.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.2")
		reqHTTPS.Header.Set("X-Forwarded-Proto", "https")
		reqHTTPS.Header.Set("Forwarded", "for=1.2.3.4;proto=http")
		h.ServeHTTP(httptest.NewRecorder(), reqHTTPS)

		if gotScheme != "https" || !gotHTTPS {
			t.Errorf("HTTPS request downgraded: scheme=%q IsHTTPS=%v, want https/true", gotScheme, gotHTTPS)
		}
	})

	t.Run("empty header list, nil Header, and nil next do not panic", func(t *testing.T) {
		var gotForwarded string
		noOp := StripHeaders("", "   ")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotForwarded = r.Header.Get("Forwarded")
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Forwarded", "proto=https")
		noOp.ServeHTTP(httptest.NewRecorder(), req)
		if gotForwarded != "proto=https" {
			t.Errorf("empty StripHeaders modified header: got %q, want proto=https", gotForwarded)
		}

		// nil r.Header must not panic.
		called := false
		StripHeaders("Forwarded")(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(httptest.NewRecorder(), &http.Request{Method: http.MethodGet})
		if !called {
			t.Error("handler was not invoked for request with nil Header")
		}

		// nil next responds 404 both with and without configured headers.
		for _, mw := range []chain.Middleware{StripHeaders("Forwarded"), StripHeaders()} {
			rec := httptest.NewRecorder()
			mw(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
			if rec.Code != http.StatusNotFound {
				t.Errorf("StripHeaders(nil) status = %d, want 404", rec.Code)
			}
		}
	})

	t.Run("pass-through does not allocate", func(t *testing.T) {
		h := StripHeaders("Forwarded", "X-Forwarded-Host")(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		req.Header.Set("X-Forwarded-Proto", "https")
		w := httptest.NewRecorder()

		if allocs := testing.AllocsPerRun(100, func() { h.ServeHTTP(w, req) }); allocs != 0 {
			t.Errorf("allocations per pass-through request = %v, want 0", allocs)
		}
	})

	t.Run("custom header names are stripped without validation", func(t *testing.T) {
		var gotCustom, gotOther string
		h := StripHeaders("x-my-proxy_secret")(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			gotCustom = r.Header.Get("X-My-Proxy_secret")
			gotOther = r.Header.Get("X-Other")
		}))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("X-My-Proxy_secret", "spoofed")
		req.Header.Set("X-Other", "keep")
		h.ServeHTTP(httptest.NewRecorder(), req)

		if gotCustom != "" {
			t.Errorf("X-My-Proxy_secret = %q, want stripped", gotCustom)
		}
		if gotOther != "keep" {
			t.Errorf("X-Other = %q, want keep", gotOther)
		}
	})

	t.Run("no names strips nothing", func(t *testing.T) {
		var gotReq *http.Request
		h := StripHeaders()(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { gotReq = r }))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Header.Set("Forwarded", "proto=https")
		h.ServeHTTP(httptest.NewRecorder(), req)

		if gotReq != req || gotReq.Header.Get("Forwarded") != "proto=https" {
			t.Error("StripHeaders() must pass the request through unchanged")
		}
	})

	t.Run("concurrent requests are race-free", func(t *testing.T) {
		h := StripHeaders("Forwarded", "X-Forwarded-Host")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if len(r.Header.Values("Forwarded")) != 0 || len(r.Header.Values("X-Forwarded-Host")) != 0 {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))

		var wg sync.WaitGroup
		for i := range 32 {
			wg.Go(func() {
				req := httptest.NewRequest(http.MethodGet, "/", nil)
				if i%2 == 0 {
					req.Header.Set("Forwarded", "for=1.2.3.4;proto=https")
					req.Header.Set("X-Forwarded-Host", "evil.com")
				}
				req.Header.Set("X-Forwarded-Proto", "https")
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Errorf("goroutine %d: status = %d, want 200", i, rec.Code)
				}
			})
		}
		wg.Wait()
	})
}
