package requestlog

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"
	"github.com/dustedcodes/go-pkg/http/middleware/proxy"
	"github.com/dustedcodes/go-pkg/logging/handler/logfmt"
	"github.com/dustedcodes/go-pkg/logging/slogctx"
	"go.opentelemetry.io/otel/trace"
)

func TestRequestAttributes(t *testing.T) {
	tests := []struct {
		name           string
		headers        map[string]string
		remoteAddr     string
		urlScheme      string
		urlHost        string
		tls            bool
		includeHeaders []string
		excludeHeaders []string
		want           map[string]any
		forbidKeys     []string
	}{
		{
			name:       "Basic Request (Fail-Closed Defaults Ignore Raw Forwarding Headers)",
			headers:    map[string]string{"User-Agent": "Go-Test", "X-Custom": "ignored", "X-Forwarded-For": "1.2.3.4", "X-Forwarded-Host": "evil.com", "X-Forwarded-Proto": "https", "Forwarded": "for=1.2.3.4;host=evil.com;proto=https"},
			remoteAddr: "127.0.0.1:12345",
			want: map[string]any{
				"network.protocol.name":    "http",
				"network.protocol.version": "1.1",
				"http.request.method":      "GET",
				"url.path":                 "/",
				"url.scheme":               "http",
				"user_agent.original":      "Go-Test",
				"client.address":           "127.0.0.1",
				"client.port":              int64(12345),
				"server.address":           "example.com",
				"server.port":              int64(80),
			},
			forbidKeys: []string{"http.request.header.x-custom", "http.request.header.user-agent"},
		},
		{
			name: "HTTPS Request",
			headers: map[string]string{
				"User-Agent": "Go-Test",
			},
			remoteAddr: "127.0.0.1:12345",
			tls:        true,
			want: map[string]any{
				"url.scheme":  "https",
				"server.port": int64(443),
			},
		},
		{
			name:       "Resolved URL Scheme, Host, And Rewritten RemoteAddr",
			remoteAddr: "203.0.113.55",
			urlScheme:  "HTTPS",
			urlHost:    "api.example.com:8443",
			want: map[string]any{
				"client.address": "203.0.113.55",
				"server.address": "api.example.com",
				"server.port":    int64(8443),
				"url.scheme":     "https",
			},
			forbidKeys: []string{"client.port"},
		},
		{
			name:       "IPv4-Mapped IPv6 RemoteAddr Is Unmapped Consistently",
			remoteAddr: "[::ffff:203.0.113.5]:54321",
			want: map[string]any{
				"client.address":       "203.0.113.5",
				"client.port":          int64(54321),
				"network.peer.address": "203.0.113.5",
				"network.peer.port":    int64(54321),
			},
		},
		{
			name: "Opt-In IncludeHeaders Still Redacts Sensitive And Excluded Headers",
			headers: map[string]string{
				"Authorization": "Bearer top-secret",
				"Cookie":        "session=secret",
				"X-API-Key":     "key-123",
				"X-Custom":      "hide-me",
				"User-Agent":    "Go-Test",
				"X-Tenant-ID":   "acme",
			},
			includeHeaders: []string{"Authorization", "Cookie", "X-API-Key", "X-Custom", "User-Agent", "X-Tenant-ID"},
			excludeHeaders: []string{"X-Custom"},
			want: map[string]any{
				"http.request.header.user-agent":  "Go-Test",
				"http.request.header.x-tenant-id": "acme",
			},
			forbidKeys: []string{
				"http.request.header.authorization",
				"http.request.header.cookie",
				"http.request.header.x-api-key",
				"http.request.header.x-custom",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			req.RemoteAddr = tt.remoteAddr
			if tt.urlScheme != "" || tt.urlHost != "" {
				req.URL = &url.URL{Scheme: tt.urlScheme, Host: tt.urlHost, Path: "/"}
			}
			if tt.tls {
				req.TLS = &tls.ConnectionState{}
			}

			attrs := requestAttributesWithOptions(req, attrOptions{
				includeMap: buildHeaderSet(tt.includeHeaders),
				excludeMap: buildExcludeMap(tt.excludeHeaders),
			})
			attrMap := make(map[string]any, len(attrs))
			for _, kv := range attrs {
				attrMap[kv.Key] = kv.Value.Any()
			}

			for k, v := range tt.want {
				if !reflect.DeepEqual(attrMap[k], v) {
					t.Errorf("Attribute %s mismatch: got %v, want %v", k, attrMap[k], v)
				}
			}

			for _, key := range tt.forbidKeys {
				if _, exists := attrMap[key]; exists {
					t.Errorf("Attribute %s should not be logged", key)
				}
			}
		})
	}
}

func TestRequestScopedLoggingAndLevels(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		body       string
		wantLevel  string
	}{
		{name: "200 OK logs at INFO", statusCode: http.StatusOK, body: "hello", wantLevel: "level=INFO"},
		{name: "404 Not Found logs at WARN", statusCode: http.StatusNotFound, body: "missing", wantLevel: "level=WARN"},
		{name: "503 Unavailable logs at ERROR", statusCode: http.StatusServiceUnavailable, body: "down", wantLevel: "level=ERROR"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			// Zero-value defaults (only BaseHandler set): logging enabled, query & headers omitted.
			mw := Middleware(Options{
				BaseHandler:          logfmt.NewHandler(logfmt.Options{Writer: &buf}),
				WriteRequestIDHeader: true,
				TrustedProxies:       testPeerPrefix, // httptest requests come from 192.0.2.1
			})

			var gotReqID string
			handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if slogctx.FromContext(r.Context()) == slog.Default() {
					t.Error("expected request-scoped logger in context")
				}
				gotReqID, _ = RequestIDFromContext(r.Context())
				w.WriteHeader(tt.statusCode)
				_, _ = w.Write([]byte(tt.body))
			}))

			req := httptest.NewRequest(http.MethodPost, "/orders?token=secret", strings.NewReader("payload"))
			req.Header.Set("X-Request-ID", "req-abc-123")
			req.Header.Set("X-Random-Secret", "should-not-log")
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if gotReqID != "req-abc-123" || rec.Header().Get("X-Request-ID") != "req-abc-123" {
				t.Errorf("request ID ctx=%q header=%q, want req-abc-123", gotReqID, rec.Header().Get("X-Request-ID"))
			}

			out := buf.String()
			for _, want := range []string{
				tt.wantLevel,
				`msg="HTTP request completed"`,
				"request.id=req-abc-123",
				"http.request.method=POST",
				"url.path=/orders",
				"http.request.body.size=7",
				"http.response.status_code=" + httpStatusStr(tt.statusCode),
				"http.response.body.size=" + httpStatusStr(len(tt.body)),
				"http.server.request.duration=",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("output %q missing %q", out, want)
				}
			}
			for _, forbid := range []string{"token=secret", "url.query=", "should-not-log", "http.request.header."} {
				if strings.Contains(out, forbid) {
					t.Errorf("output %q must not contain %q by default", out, forbid)
				}
			}
		})
	}
}

func TestRequestScopedSkipAndDisableRequestLogging(t *testing.T) {
	var buf bytes.Buffer
	mw := Middleware(Options{
		BaseHandler: logfmt.NewHandler(logfmt.Options{Writer: &buf}),
		Skip: func(r *http.Request) bool {
			return r.URL.Path == "/ping"
		},
	})

	var reqID string
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID, _ = RequestIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/ping", nil))
	if reqID == "" {
		t.Error("expected request ID in context even when request log is skipped")
	}
	if buf.Len() != 0 {
		t.Errorf("expected no log output for skipped /ping, got %q", buf.String())
	}

	// DisableRequestLogging suppresses logs for all paths.
	mwDisabled := Middleware(Options{
		BaseHandler:           logfmt.NewHandler(logfmt.Options{Writer: &buf}),
		DisableRequestLogging: true,
	})
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID, _ = RequestIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})
	mwDisabled(inner).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/orders", nil))
	if buf.Len() != 0 {
		t.Errorf("expected no log output when DisableRequestLogging=true, got %q", buf.String())
	}
}

func TestRequestScopedIncludeQueryAndSanitizeRequestID(t *testing.T) {
	var buf bytes.Buffer
	mw := Middleware(Options{
		BaseHandler:    logfmt.NewHandler(logfmt.Options{Writer: &buf}),
		IncludeQuery:   true,
		TrustedProxies: testPeerPrefix,
	})

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = w
	}))

	req := httptest.NewRequest(http.MethodGet, "/search?q=golang", nil)
	req.Header.Set("X-Request-ID", "bad\r\nid")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	out := buf.String()
	if !strings.Contains(out, `url.query="q=golang"`) {
		t.Errorf("expected query when IncludeQuery=true, got %q", out)
	}
	if !strings.Contains(out, "http.response.status_code=200") {
		t.Errorf("expected default 200 status, got %q", out)
	}
	if !strings.Contains(out, "http.response.body.size=0") {
		t.Errorf("expected 0 response bytes, got %q", out)
	}
	if strings.Contains(out, "request.id=bad") || strings.Contains(out, `request.id="bad`) {
		t.Errorf("unsanitized X-Request-ID leaked into request.id: %q", out)
	}
}

func TestRequestScopedTraceCorrelationWithLogfmt(t *testing.T) {
	traceID, err := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
	if err != nil {
		t.Fatalf("TraceIDFromHex: %v", err)
	}
	spanID, err := trace.SpanIDFromHex("00f067aa0ba902b7")
	if err != nil {
		t.Fatalf("SpanIDFromHex: %v", err)
	}
	spanCtx := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
	})

	for _, addTrace := range []bool{false, true} {
		name := "AddTrace=false"
		if addTrace {
			name = "AddTrace=true"
		}
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			mw := Middleware(Options{
				BaseHandler: logfmt.NewHandler(logfmt.Options{Writer: &buf}),
				AddTrace:    addTrace,
			})

			handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				slogctx.Info(r.Context(), "inside handler")
				w.WriteHeader(http.StatusAccepted)
			}))

			req := httptest.NewRequest(http.MethodGet, "/trace", nil)
			req = req.WithContext(trace.ContextWithSpanContext(req.Context(), spanCtx))
			handler.ServeHTTP(httptest.NewRecorder(), req)

			lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
			if len(lines) != 2 {
				t.Fatalf("expected 2 log lines, got %d: %q", len(lines), buf.String())
			}
			for _, line := range lines {
				if c := strings.Count(line, "trace_id=4bf92f3577b34da6a3ce929d0e0e4736"); c != 1 {
					t.Errorf("expected exactly 1 trace_id in line %q, got %d", line, c)
				}
				if c := strings.Count(line, "span_id=00f067aa0ba902b7"); c != 1 {
					t.Errorf("expected exactly 1 span_id in line %q, got %d", line, c)
				}
			}
		})
	}
}

type nonFlusherWriter struct {
	header http.Header
	code   int
}

func (w *nonFlusherWriter) Header() http.Header         { return w.header }
func (w *nonFlusherWriter) Write(b []byte) (int, error) { return len(b), nil }
func (w *nonFlusherWriter) WriteHeader(code int)        { w.code = code }

type statusTrackingWriter struct {
	header      http.Header
	code        int
	wroteHeader bool
	flushed     bool
}

func (w *statusTrackingWriter) Header() http.Header { return w.header }
func (w *statusTrackingWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return len(b), nil
}

func (w *statusTrackingWriter) WriteHeader(code int) {
	if w.wroteHeader {
		return
	}
	if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
		return
	}
	w.code = code
	w.wroteHeader = true
}

func (w *statusTrackingWriter) Flush() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	w.flushed = true
}

func TestResponseRecorder1xxDuplicateAndUnwrap(t *testing.T) {
	t.Run("1xx informational followed by final status and Flush", func(t *testing.T) {
		var buf bytes.Buffer
		mw := Middleware(Options{
			BaseHandler: logfmt.NewHandler(logfmt.Options{Writer: &buf}),
		})

		handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusEarlyHints)
			w.WriteHeader(http.StatusCreated)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("ok"))
			rc := http.NewResponseController(w)
			if err := rc.Flush(); err != nil {
				t.Errorf("Flush via ResponseController failed: %v", err)
			}
		}))

		w := &statusTrackingWriter{header: make(http.Header)}
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/hints", nil))

		if w.code != http.StatusCreated || !w.flushed {
			t.Errorf("writer code=%d flushed=%v, want 201 and true", w.code, w.flushed)
		}
		out := buf.String()
		if !strings.Contains(out, "http.response.status_code=201") {
			t.Errorf("expected status 201, got %q", out)
		}
		if !strings.Contains(out, "level=INFO") {
			t.Errorf("expected INFO level for 201, got %q", out)
		}
	})

	t.Run("Pre-header Flush commits implicit 200 OK matching wire response", func(t *testing.T) {
		var buf bytes.Buffer
		mw := Middleware(Options{
			BaseHandler: logfmt.NewHandler(logfmt.Options{Writer: &buf}),
		})

		handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			rc := http.NewResponseController(w)
			if err := rc.Flush(); err != nil {
				t.Errorf("Flush via ResponseController failed: %v", err)
			}
			// Subsequent WriteHeader is ignored on the wire after Flush committed 200 OK.
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("ok"))
		}))

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/flush", nil))

		if rec.Code != http.StatusOK {
			t.Errorf("rec.Code = %d, want 200", rec.Code)
		}
		out := buf.String()
		if !strings.Contains(out, "http.response.status_code=200") {
			t.Errorf("expected logged status 200 matching wire response, got %q", out)
		}
	})

	t.Run("Non-flushable writer returns ErrNotSupported without committing header", func(t *testing.T) {
		var buf bytes.Buffer
		mw := Middleware(Options{
			BaseHandler: logfmt.NewHandler(logfmt.Options{Writer: &buf}),
		})

		handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if err := http.NewResponseController(w).Flush(); !errors.Is(err, http.ErrNotSupported) {
				t.Errorf("Flush() err = %v, want http.ErrNotSupported", err)
			}
			w.WriteHeader(http.StatusAccepted)
		}))

		w := &nonFlusherWriter{header: make(http.Header)}
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/noflush", nil))

		if w.code != http.StatusAccepted {
			t.Errorf("w.code = %d, want 202", w.code)
		}
		if !strings.Contains(buf.String(), "http.response.status_code=202") {
			t.Errorf("expected logged status 202, got %q", buf.String())
		}
	})
}

func TestRequestScopedConcurrent(t *testing.T) {
	var buf bytes.Buffer
	mw := Middleware(Options{
		BaseHandler: logfmt.NewHandler(logfmt.Options{Writer: &buf}),
	})
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 10 {
				handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/ping", nil))
			}
		})
	}
	wg.Wait()

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 160 {
		t.Errorf("expected 160 log lines, got %d", len(lines))
	}
}

func TestNewUUIDv4AndSanitizeRequestID(t *testing.T) {
	uuidv4Re := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

	seen := make(map[string]struct{}, 64)
	for range 64 {
		id := newUUIDv4()
		if !uuidv4Re.MatchString(id) {
			t.Fatalf("newUUIDv4() = %q, want valid RFC 9562 UUIDv4", id)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("newUUIDv4() produced duplicate UUID %q", id)
		}
		seen[id] = struct{}{}
	}

	if got := sanitizeRequestID("  req-123  "); got != "req-123" {
		t.Errorf("sanitizeRequestID valid = %q, want %q", got, "req-123")
	}
	for _, invalid := range []string{"", "   ", "bad\nid", "bad id", "bad\x7fid", "bad\u009bid", "é", strings.Repeat("a", maxRequestIDLen+1)} {
		if got := sanitizeRequestID(invalid); !uuidv4Re.MatchString(got) {
			t.Errorf("sanitizeRequestID(%q) = %q, want generated UUIDv4", invalid, got)
		}
	}
}

func TestRequestAttributes_PortOnlyForwardedHostAndNilURL(t *testing.T) {
	// Port-only X-Forwarded-Host must fall back to r.Host instead of dropping server.address.
	host, port := firstHostPort(":8443", "example.com:8080")
	if host != "example.com" || port != 8080 {
		t.Fatalf("firstHostPort = (%q, %d), want (example.com, 8080)", host, port)
	}

	// Nil r.URL must not panic.
	req := &http.Request{Method: http.MethodGet, Proto: "HTTP/1.1", Host: "example.com"}
	attrs := requestAttributesWithOptions(req, attrOptions{})
	if len(attrs) == 0 {
		t.Fatal("expected non-empty attrs for request with nil URL")
	}
}

func httpStatusStr(v int) string {
	return strings.TrimSpace(slog.IntValue(v).String())
}

func TestRequestScopedProxyComposition(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	t.Run("Standalone requestlog ignores raw forwarding headers", func(t *testing.T) {
		var buf bytes.Buffer
		mw := Middleware(Options{
			BaseHandler: logfmt.NewHandler(logfmt.Options{Writer: &buf}),
		})
		handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "http://example.com/blog", nil)
		req.RemoteAddr = "198.51.100.42:55555"
		req.Header.Set("Forwarded", "for=1.2.3.4;host=evil.com;proto=https")
		req.Header.Set("X-Forwarded-For", "1.2.3.4")
		req.Header.Set("X-Forwarded-Host", "evil.com")
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Real-IP", "1.2.3.4")

		handler.ServeHTTP(httptest.NewRecorder(), req)
		out := buf.String()

		for _, want := range []string{
			"client.address=198.51.100.42",
			"server.address=example.com",
			"url.scheme=http",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("output %q missing %q", out, want)
			}
		}
		for _, forbid := range []string{"1.2.3.4", "evil.com"} {
			if strings.Contains(out, forbid) {
				t.Errorf("output %q should not contain %q", out, forbid)
			}
		}
	})

	t.Run("Composes after proxy.ForwardedHeadersFromTrusted with X-Forwarded-* headers", func(t *testing.T) {
		var buf bytes.Buffer
		logMW := Middleware(Options{
			BaseHandler: logfmt.NewHandler(logfmt.Options{Writer: &buf}),
		})
		handler := proxy.ForwardedHeadersFromTrusted(trusted, 1)(logMW(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})))

		req := httptest.NewRequest(http.MethodGet, "http://internal:3000/blog", nil)
		req.RemoteAddr = "10.0.1.5:443"
		req.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.10")
		req.Header.Set("X-Forwarded-Host", "dusted.codes")
		req.Header.Set("X-Forwarded-Proto", "https")

		handler.ServeHTTP(httptest.NewRecorder(), req)
		out := buf.String()

		for _, want := range []string{
			"client.address=203.0.113.10",
			"server.address=dusted.codes",
			"url.scheme=https",
			"network.peer.address=10.0.1.5",
			"network.peer.port=443",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("output %q missing %q", out, want)
			}
		}
		if strings.Contains(out, "1.2.3.4") {
			t.Errorf("spoofed leftmost IP leaked into logs: %q", out)
		}
	})

	t.Run("Composes after proxy.ForwardedHeadersFromTrusted with RFC 7239 Forwarded and blocks spoofed hop", func(t *testing.T) {
		var buf bytes.Buffer
		logMW := Middleware(Options{
			BaseHandler: logfmt.NewHandler(logfmt.Options{Writer: &buf}),
		})
		handler := proxy.ForwardedHeadersFromTrusted(trusted, 2)(logMW(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})))

		req := httptest.NewRequest(http.MethodGet, "http://internal:3000/blog", nil)
		req.RemoteAddr = "10.0.1.5:443"
		req.Header.Set("Forwarded", "for=1.2.3.4;host=evil.com:8443;proto=https, for=198.51.100.17, for=10.0.0.9")

		handler.ServeHTTP(httptest.NewRecorder(), req)
		out := buf.String()

		for _, want := range []string{
			"client.address=198.51.100.17",
			"server.address=internal",
			"server.port=3000",
			"url.scheme=http",
			"network.peer.address=10.0.1.5",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("output %q missing %q", out, want)
			}
		}
		for _, forbid := range []string{"1.2.3.4", "evil.com", "8443"} {
			if strings.Contains(out, forbid) {
				t.Errorf("spoofed Forwarded data %q leaked into logs: %q", forbid, out)
			}
		}
	})

	t.Run("Composes after proxy.RealIPFromTrusted using custom header consistently", func(t *testing.T) {
		var buf bytes.Buffer
		logMW := Middleware(Options{
			BaseHandler: logfmt.NewHandler(logfmt.Options{Writer: &buf}),
		})
		handler := proxy.RealIPFromTrusted(trusted, "CF-Connecting-IP")(logMW(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})))

		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.RemoteAddr = "10.0.1.5:443"
		req.Header.Set("CF-Connecting-IP", "203.0.113.77")
		req.Header.Set("X-Forwarded-For", "6.6.6.6")

		handler.ServeHTTP(httptest.NewRecorder(), req)
		out := buf.String()

		for _, want := range []string{
			"client.address=203.0.113.77",
			"network.peer.address=10.0.1.5",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("output %q missing %q", out, want)
			}
		}
		if strings.Contains(out, "6.6.6.6") {
			t.Errorf("unrelated X-Forwarded-For leaked into logs: %q", out)
		}
	})

	t.Run("Nil next handler falls back to 404 without panicking", func(t *testing.T) {
		var buf bytes.Buffer
		mw := Middleware(Options{
			BaseHandler: logfmt.NewHandler(logfmt.Options{Writer: &buf}),
		})
		rec := httptest.NewRecorder()
		mw(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/missing", nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("status = %d, want 404", rec.Code)
		}
		if !strings.Contains(buf.String(), "http.response.status_code=404") {
			t.Errorf("expected 404 completion log, got %q", buf.String())
		}
	})
}

func TestRequestIDFromContextMissing(t *testing.T) {
	if id, ok := RequestIDFromContext(context.Background()); ok || id != "" {
		t.Errorf("RequestIDFromContext(empty) = (%q, %v), want (\"\", false)", id, ok)
	}
	//nolint:staticcheck // nil context is the case under test.
	if id, ok := RequestIDFromContext(nil); ok || id != "" {
		t.Errorf("RequestIDFromContext(nil) = (%q, %v), want (\"\", false)", id, ok)
	}

	var gotOK bool
	Middleware(Options{BaseHandler: slog.DiscardHandler})(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, gotOK = RequestIDFromContext(r.Context())
	})).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	if !gotOK {
		t.Error("RequestIDFromContext inside Middleware must report true")
	}
}

// testPeerPrefix contains httptest.NewRequest's RemoteAddr (192.0.2.1:1234).
var testPeerPrefix = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}

var uuidv4 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestRequestIDTrust(t *testing.T) {
	tests := []struct {
		name       string
		trusted    []netip.Prefix
		remoteAddr string
		header     string
		wantHeader bool // true: the incoming ID is kept; false: a UUID is generated
	}{
		{"no trusted proxies", nil, "192.0.2.1:1234", "client-chosen", false},
		{"untrusted peer", testPeerPrefix, "198.51.100.7:1234", "client-chosen", false},
		{"trusted peer", testPeerPrefix, "192.0.2.1:1234", "ingress-id", true},
		{"trusted IPv4-mapped peer", testPeerPrefix, "[::ffff:192.0.2.1]:1234", "ingress-id", true},
		{"trusted peer, invalid ID", testPeerPrefix, "192.0.2.1:1234", "bad id", false},
		{"trusted peer, no ID", testPeerPrefix, "192.0.2.1:1234", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got string
			h := Middleware(Options{BaseHandler: slog.DiscardHandler, TrustedProxies: tt.trusted})(
				http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					got, _ = RequestIDFromContext(r.Context())
				}))
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tt.remoteAddr
			if tt.header != "" {
				req.Header.Set("X-Request-ID", tt.header)
			}
			h.ServeHTTP(httptest.NewRecorder(), req)
			if tt.wantHeader && got != tt.header {
				t.Errorf("request ID = %q, want %q", got, tt.header)
			}
			if !tt.wantHeader && !uuidv4.MatchString(got) {
				t.Errorf("request ID = %q, want a generated UUIDv4", got)
			}
		})
	}
}

func TestRequestIDTrustBehindProxyMiddleware(t *testing.T) {
	// proxy rewrites RemoteAddr to the client IP; trust is still decided by the original peer.
	var got string
	h := chain.Compose(
		proxy.ForwardedHeadersFromTrusted(testPeerPrefix, 1),
		Middleware(Options{BaseHandler: slog.DiscardHandler, TrustedProxies: testPeerPrefix}),
	)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got, _ = RequestIDFromContext(r.Context())
	}))
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	req.Header.Set("X-Request-ID", "ingress-id")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if got != "ingress-id" {
		t.Errorf("request ID = %q, want ingress-id", got)
	}
}

func TestPanicsAreLogged(t *testing.T) {
	tests := []struct {
		name      string
		handler   http.HandlerFunc
		wantPanic any
		want      []string
	}{
		{
			name:      "panic before writing",
			handler:   func(http.ResponseWriter, *http.Request) { panic("boom") },
			wantPanic: "boom",
			want:      []string{"level=ERROR", "http.response.status_code=500", "error.type=panic"},
		},
		{
			name: "panic after writing a status",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusAccepted)
				panic("late")
			},
			wantPanic: "late",
			want:      []string{"level=ERROR", "http.response.status_code=202", "error.type=panic"},
		},
		{
			name: "aborted handler",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("partial"))
				panic(http.ErrAbortHandler)
			},
			wantPanic: http.ErrAbortHandler,
			want:      []string{"level=INFO", "http.response.status_code=200", "http.response.body.size=7", "error.type=aborted"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			h := Middleware(Options{BaseHandler: logfmt.NewHandler(logfmt.Options{Writer: &buf})})(tt.handler)
			func() {
				defer func() {
					if p := recover(); p != tt.wantPanic {
						t.Errorf("re-panicked with %v, want %v", p, tt.wantPanic)
					}
				}()
				h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/x", nil))
			}()
			for _, want := range tt.want {
				if !strings.Contains(buf.String(), want) {
					t.Errorf("log %q missing %q", buf.String(), want)
				}
			}
		})
	}
}

// readerFromWriter records whether ReadFrom was used.
type readerFromWriter struct {
	*httptest.ResponseRecorder
	readFromCalls int
}

func (w *readerFromWriter) ReadFrom(src io.Reader) (int64, error) {
	w.readFromCalls++
	return io.Copy(w.ResponseRecorder, src)
}

func TestReadFromKeepsFastPathAndCountsBytes(t *testing.T) {
	var buf bytes.Buffer
	h := Middleware(Options{BaseHandler: logfmt.NewHandler(logfmt.Options{Writer: &buf})})(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			// A plain io.Reader (no WriterTo), as for files, so io.Copy uses w's ReadFrom.
			src := struct{ io.Reader }{strings.NewReader("hello world")}
			if _, err := io.Copy(w, src); err != nil {
				t.Errorf("io.Copy: %v", err)
			}
		}))
	w := &readerFromWriter{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/file", nil))

	if w.readFromCalls != 1 {
		t.Errorf("underlying ReadFrom called %d times, want 1", w.readFromCalls)
	}
	if w.Code != http.StatusOK || w.Body.String() != "hello world" {
		t.Errorf("response = %d %q", w.Code, w.Body)
	}
	if !strings.Contains(buf.String(), "http.response.body.size=11") {
		t.Errorf("log %q missing body size 11", buf.String())
	}
}
