package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"testing"
)

func TestParseForwarded(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   []ForwardedElement
	}{
		{
			name:   "empty header",
			header: "",
			want:   nil,
		},
		{
			name:   "single element",
			header: "for=192.0.2.60;proto=http;by=203.0.113.43",
			want: []ForwardedElement{
				{
					For:   "192.0.2.60",
					Proto: "http",
					By:    "203.0.113.43",
				},
			},
		},
		{
			name:   "multiple elements",
			header: "for=192.0.2.43, for=198.51.100.17",
			want: []ForwardedElement{
				{
					For: "192.0.2.43",
				},
				{
					For: "198.51.100.17",
				},
			},
		},
		{
			name:   "quoted strings",
			header: `for="192.0.2.60";proto=http;by="203.0.113.43"`,
			want: []ForwardedElement{
				{
					For:   "192.0.2.60",
					Proto: "http",
					By:    "203.0.113.43",
				},
			},
		},
		{
			name:   "case insensitive keys",
			header: "For=192.0.2.60;PROTO=http;By=203.0.113.43",
			want: []ForwardedElement{
				{
					For:   "192.0.2.60",
					Proto: "http",
					By:    "203.0.113.43",
				},
			},
		},
		{
			name:   "ipv6",
			header: `for="[2001:db8:cafe::17]:4711"`,
			want: []ForwardedElement{
				{
					For: "[2001:db8:cafe::17]:4711",
				},
			},
		},
		{
			name:   "multiple parameters with host",
			header: "for=192.0.2.60;proto=http;host=example.com",
			want: []ForwardedElement{
				{
					For:   "192.0.2.60",
					Proto: "http",
					Host:  "example.com",
				},
			},
		},
		{
			name:   "malformed - missing value",
			header: "for=;proto=http",
			want: []ForwardedElement{
				{
					For:   "",
					Proto: "http",
				},
			},
		},
		{
			name:   "malformed - no equals",
			header: "for192.0.2.60;proto=http",
			want: []ForwardedElement{
				{
					Proto: "http",
				},
			},
		},
		{
			name:   "whitespace handling",
			header: " for = 192.0.2.60 ; proto = http ",
			want: []ForwardedElement{
				{
					For:   "192.0.2.60",
					Proto: "http",
				},
			},
		},
		{
			name:   "quoted string containing comma and semicolon",
			header: `for="192.0.2.60";host="a;b,c";proto=https`,
			want: []ForwardedElement{
				{
					For:   "192.0.2.60",
					Host:  "a;b,c",
					Proto: "https",
				},
			},
		},
		{
			name:   "malformed - unclosed quote returns nil",
			header: `for="1.2.3.4, for=203.0.113.9`,
			want:   nil,
		},
		{
			name:   "malformed - quote flip injection returns nil",
			header: `for="1.2.3.4, for="203.0.113.9";proto=https`,
			want:   nil,
		},
		{
			name:   "malformed - stray quote in key returns nil",
			header: `fo"r=1.2.3.4, for=203.0.113.9`,
			want:   nil,
		},
		{
			name:   "garbage element without key=value is skipped",
			header: `garbage, for=203.0.113.9`,
			want: []ForwardedElement{
				{
					For: "203.0.113.9",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ParseForwarded(tt.header)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ParseForwarded() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestForwardedHeaders_RFC7239AndSpoofingProtection(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	t.Run("Single trusted proxy RFC 7239 Forwarded sets RemoteAddr, URL.Scheme, and URL.Host", func(t *testing.T) {
		var gotRemote, gotScheme, gotURLHost, gotReqHost string
		h := ForwardedHeadersFromTrusted(trusted, 1)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotRemote = r.RemoteAddr
			gotScheme = r.URL.Scheme
			gotURLHost = r.URL.Host
			gotReqHost = r.Host
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "http://internal:3000/api", nil)
		req.RemoteAddr = "10.0.0.5:443"
		req.Header.Set("Forwarded", `for="[2001:db8::1]:4711";host=api.example.com:8443;proto=https`)

		h.ServeHTTP(httptest.NewRecorder(), req)
		if gotRemote != "2001:db8::1" {
			t.Errorf("RemoteAddr = %q, want 2001:db8::1", gotRemote)
		}
		if gotScheme != "https" {
			t.Errorf("URL.Scheme = %q, want https", gotScheme)
		}
		if gotURLHost != "api.example.com:8443" {
			t.Errorf("URL.Host = %q, want api.example.com:8443", gotURLHost)
		}
		if gotReqHost != "internal:3000" {
			t.Errorf("r.Host = %q, want unchanged internal:3000", gotReqHost)
		}
		// Original caller URL must not be mutated.
		if req.URL.Host != "internal:3000" || req.URL.Scheme != "http" {
			t.Errorf("caller req.URL was mutated: scheme=%q host=%q", req.URL.Scheme, req.URL.Host)
		}
	})

	t.Run("Client-spoofed Forwarded host and proto left of untrusted hop are blocked", func(t *testing.T) {
		var gotRemote, gotScheme, gotURLHost string
		h := ForwardedHeadersFromTrusted(trusted, 2)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotRemote = r.RemoteAddr
			gotScheme = r.URL.Scheme
			gotURLHost = r.URL.Host
			w.WriteHeader(http.StatusOK)
		}))

		// Attacker injects leftmost element with spoofed for, host, and proto.
		// Edge trusted proxy appends real client IP; internal trusted proxy appends edge proxy IP.
		req := httptest.NewRequest(http.MethodGet, "http://internal:3000/", nil)
		req.RemoteAddr = "10.0.0.1:443"
		req.Header.Set("Forwarded", "for=1.2.3.4;host=evil.com:8443;proto=https, for=198.51.100.17, for=10.0.0.9")

		h.ServeHTTP(httptest.NewRecorder(), req)
		if gotRemote != "198.51.100.17" {
			t.Errorf("RemoteAddr = %q, want 198.51.100.17", gotRemote)
		}
		if gotScheme != "http" {
			t.Errorf("spoofed proto accepted: URL.Scheme = %q, want http", gotScheme)
		}
		if gotURLHost != "internal:3000" {
			t.Errorf("spoofed host accepted: URL.Host = %q, want internal:3000", gotURLHost)
		}
	})

	t.Run("Two trusted proxies prefer outermost trusted proxy host and proto", func(t *testing.T) {
		var gotRemote, gotScheme, gotURLHost string
		h := ForwardedHeadersFromTrusted(trusted, 2)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotRemote = r.RemoteAddr
			gotScheme = r.URL.Scheme
			gotURLHost = r.URL.Host
			w.WriteHeader(http.StatusOK)
		}))

		// Edge TLS proxy receives HTTPS for public.example.com; inner HTTP hop appends internal values.
		req := httptest.NewRequest(http.MethodGet, "http://internal:3000/", nil)
		req.RemoteAddr = "10.0.0.1:443"
		req.Header.Set("Forwarded", "for=198.51.100.17;host=public.example.com;proto=https, for=10.0.0.9;host=internal:3000;proto=http")

		h.ServeHTTP(httptest.NewRecorder(), req)
		if gotRemote != "198.51.100.17" {
			t.Errorf("RemoteAddr = %q, want 198.51.100.17", gotRemote)
		}
		if gotScheme != "https" {
			t.Errorf("URL.Scheme = %q, want https", gotScheme)
		}
		if gotURLHost != "public.example.com" {
			t.Errorf("URL.Host = %q, want public.example.com", gotURLHost)
		}
	})

	t.Run("X-Forwarded-Host uses last token and ignores invalid or port-only host", func(t *testing.T) {
		var gotURLHost string
		h := ForwardedHeadersFromTrusted(trusted, 1)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotURLHost = r.URL.Host
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "http://internal:3000/", nil)
		req.RemoteAddr = "10.0.0.1:443"
		req.Header.Set("X-Forwarded-Host", "evil.com, example.com:8080")
		h.ServeHTTP(httptest.NewRecorder(), req)
		if gotURLHost != "example.com:8080" {
			t.Errorf("URL.Host = %q, want example.com:8080", gotURLHost)
		}

		for _, badHost := range []string{":8443", "evil.com/path", "evil.com?x=1", "[::1", "bad host"} {
			reqBad := httptest.NewRequest(http.MethodGet, "http://internal:3000/", nil)
			reqBad.RemoteAddr = "10.0.0.1:443"
			reqBad.Header.Set("X-Forwarded-Host", badHost)
			h.ServeHTTP(httptest.NewRecorder(), reqBad)
			if gotURLHost != "internal:3000" {
				t.Errorf("bad X-Forwarded-Host %q overwrote URL.Host to %q", badHost, gotURLHost)
			}
		}
	})

	t.Run("IsHTTPS supports RFC 7239 Forwarded and resists spoofed leftmost proto", func(t *testing.T) {
		reqHTTPS := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		reqHTTPS.RemoteAddr = "10.0.0.1:443"
		reqHTTPS.Header.Set("Forwarded", "for=203.0.113.5;proto=https")
		if !IsHTTPS(reqHTTPS, trusted) {
			t.Error("IsHTTPS must honor trusted Forwarded proto=https")
		}

		// Trusted Forwarded proto=http overrides X-Forwarded-Proto: https.
		reqHTTP := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		reqHTTP.RemoteAddr = "10.0.0.1:443"
		reqHTTP.Header.Set("Forwarded", "for=203.0.113.5;proto=http")
		reqHTTP.Header.Set("X-Forwarded-Proto", "https")
		if IsHTTPS(reqHTTP, trusted) {
			t.Error("IsHTTPS must prefer trusted Forwarded proto=http over X-Forwarded-Proto")
		}

		// Attacker-spoofed proto=https left of untrusted client hop must not pass IsHTTPS.
		reqSpoof := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		reqSpoof.RemoteAddr = "10.0.0.1:443"
		reqSpoof.Header.Set("Forwarded", "for=1.2.3.4;proto=https, for=203.0.113.5, for=10.0.0.2")
		if IsHTTPS(reqSpoof, trusted) {
			t.Error("IsHTTPS must reject spoofed Forwarded proto=https left of untrusted hop")
		}
	})

	t.Run("Nil next handler and nil r.URL do not panic", func(t *testing.T) {
		rec := httptest.NewRecorder()
		ForwardedHeadersFromTrusted(trusted, 1)(nil).ServeHTTP(rec, &http.Request{
			Method:     http.MethodGet,
			RemoteAddr: "10.0.0.1:443",
			Host:       "example.com",
		})
		if rec.Code != http.StatusNotFound {
			t.Errorf("ForwardedHeadersFromTrusted(nil) status = %d, want 404", rec.Code)
		}

		rec2 := httptest.NewRecorder()
		RealIPFromTrusted(trusted, "X-Real-IP")(nil).ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec2.Code != http.StatusNotFound {
			t.Errorf("RealIPFromTrusted(nil) status = %d, want 404", rec2.Code)
		}
	})
}

func FuzzParseForwarded(f *testing.F) {
	f.Add("")
	f.Add("for=192.0.2.60;proto=http;by=203.0.113.43")
	f.Add(`for="[2001:db8:cafe::17]:4711";host="a;b,c";proto=https`)
	f.Add(`for="unterminated\"quote;proto=http`)

	f.Fuzz(func(_ *testing.T, header string) {
		_ = ParseForwarded(header)
	})
}
