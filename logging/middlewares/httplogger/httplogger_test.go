package httplogger

import (
	"bytes"
	"crypto/tls"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/dustedcodes/go-pkg/logging/handlers/logfmt"
	"github.com/dustedcodes/go-pkg/logging/slogctx"
	"go.opentelemetry.io/otel/trace"
)

func TestRequestAttributes(t *testing.T) {
	tests := []struct {
		name           string
		headers        map[string]string
		remoteAddr     string
		tls            bool
		excludeHeaders []string
		want           map[string]any
	}{
		{
			name:       "Basic Request",
			headers:    map[string]string{"User-Agent": "Go-Test"},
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
				"server.port":              int64(80),
			},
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
			name: "X-Forwarded Headers",
			headers: map[string]string{
				"X-Forwarded-For":   "10.0.0.1, 10.0.0.2",
				"X-Forwarded-Host":  "example.com:8080",
				"X-Forwarded-Proto": "https",
			},
			remoteAddr: "127.0.0.1:12345",
			want: map[string]any{
				"client.address": "10.0.0.1",
				"server.address": "example.com",
				"server.port":    int64(8080),
				"url.scheme":     "https",
			},
		},
		{
			name: "Forwarded Header (RFC 7239)",
			headers: map[string]string{
				"Forwarded": "for=192.0.2.60;proto=http;by=203.0.113.43, for=198.51.100.17",
			},
			remoteAddr: "127.0.0.1:12345",
			want: map[string]any{
				"client.address": "192.0.2.60",
				"url.scheme":     "http",
				"server.port":    int64(80),
			},
		},
		{
			name: "Forwarded Header with Host and Port",
			headers: map[string]string{
				"Forwarded": "host=api.example.com:8443;proto=https",
			},
			remoteAddr: "127.0.0.1:12345",
			want: map[string]any{
				"server.address": "api.example.com",
				"server.port":    int64(8443),
				"url.scheme":     "https",
			},
		},
		{
			name: "Default Sensitive Headers Excluded",
			headers: map[string]string{
				"Authorization": "Bearer top-secret",
				"Cookie":        "session=secret",
				"X-API-Key":     "key-123",
				"User-Agent":    "Go-Test",
			},
			want: map[string]any{
				"http.request.header.user-agent": "Go-Test",
			},
		},
		{
			name: "Excluded Headers",
			headers: map[string]string{
				"Authorization": "Bearer secret",
				"X-API-Key":     "12345",
				"X-Custom":      "hide-me",
				"User-Agent":    "Go-Test",
			},
			excludeHeaders: []string{"Authorization", "x-api-key", "X-Custom"},
			want: map[string]any{
				"http.request.header.user-agent": "Go-Test",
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
			if tt.tls {
				req.TLS = &tls.ConnectionState{}
			}

			attrs := requestAttributes(req, tt.excludeHeaders)
			attrMap := make(map[string]any, len(attrs))
			for _, kv := range attrs {
				attrMap[kv.Key] = kv.Value.Any()
			}

			for k, v := range tt.want {
				if !reflect.DeepEqual(attrMap[k], v) {
					t.Errorf("Attribute %s mismatch: got %v, want %v", k, attrMap[k], v)
				}
			}

			// Check excluded headers (including sensitive defaults).
			for _, h := range append(append([]string{}, defaultExcludedHeaders...), tt.excludeHeaders...) {
				key := "http.request.header." + strings.ToLower(h)
				if _, exists := attrMap[key]; exists {
					t.Errorf("Header %s should be excluded", h)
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
			mw := RequestScoped(Config{
				BaseHandler: logfmt.NewHandler(&logfmt.Options{Writer: &buf}),
				LogRequest:  true,
			})

			handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if slogctx.GetLogger(r.Context()) == slog.Default() {
					t.Error("expected request-scoped logger in context")
				}
				w.WriteHeader(tt.statusCode)
				_, _ = w.Write([]byte(tt.body))
			}))

			req := httptest.NewRequest(http.MethodPost, "/orders?token=secret", strings.NewReader("payload"))
			req.Header.Set("X-Request-ID", "req-abc-123")
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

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
			if strings.Contains(out, "token=secret") || strings.Contains(out, "url.query=") {
				t.Errorf("query string must be omitted by default: %q", out)
			}
		})
	}
}

func TestRequestScopedIncludeQueryAndSanitizeRequestID(t *testing.T) {
	var buf bytes.Buffer
	mw := RequestScoped(Config{
		BaseHandler:  logfmt.NewHandler(&logfmt.Options{Writer: &buf}),
		LogRequest:   true,
		IncludeQuery: true,
	})

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// Return without explicit WriteHeader or Write -> should record 200 and 0 bytes.
		_ = w
	}))

	req := httptest.NewRequest(http.MethodGet, "/search?q=golang", nil)
	// Inject CRLF in X-Request-ID; must be replaced by a generated UUID.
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
			mw := RequestScoped(Config{
				BaseHandler: logfmt.NewHandler(&logfmt.Options{Writer: &buf}),
				AddTrace:    addTrace,
				LogRequest:  true,
			})

			handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				slogctx.GetLogger(r.Context()).InfoContext(r.Context(), "inside handler")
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

func TestResponseRecorder1xxDuplicateAndUnwrap(t *testing.T) {
	var buf bytes.Buffer
	mw := RequestScoped(Config{
		BaseHandler: logfmt.NewHandler(&logfmt.Options{Writer: &buf}),
		LogRequest:  true,
	})

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		rc := http.NewResponseController(w)
		if err := rc.Flush(); err != nil {
			t.Errorf("Flush via ResponseController failed: %v", err)
		}
		// 1xx informational header should not lock in the final status code.
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusCreated)
		// Second final WriteHeader should be ignored.
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("ok"))
	}))

	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/hints", nil))

	out := buf.String()
	if !strings.Contains(out, "http.response.status_code=201") {
		t.Errorf("expected status 201, got %q", out)
	}
	if !strings.Contains(out, "level=INFO") {
		t.Errorf("expected INFO level for 201, got %q", out)
	}
}

func TestRequestScopedConcurrent(t *testing.T) {
	var buf bytes.Buffer
	mw := RequestScoped(Config{
		BaseHandler: logfmt.NewHandler(&logfmt.Options{Writer: &buf}),
		LogRequest:  true,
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

func TestSplitHostPort(t *testing.T) {
	tests := []struct {
		input    string
		wantHost string
		wantPort int
	}{
		{"example.com:80", "example.com", 80},
		{"example.com", "example.com", -1},
		{"127.0.0.1:8080", "127.0.0.1", 8080},
		{"[::1]:80", "::1", 80},
		{"2001:db8::1", "2001:db8::1", -1},
		{"::1", "::1", -1},
		{":80", "", 80},
		{"invalid", "invalid", -1},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			host, port := splitHostPort(tt.input)
			if host != tt.wantHost {
				t.Errorf("splitHostPort(%q) host = %q, want %q", tt.input, host, tt.wantHost)
			}
			if port != tt.wantPort {
				t.Errorf("splitHostPort(%q) port = %d, want %d", tt.input, port, tt.wantPort)
			}
		})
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
	for _, invalid := range []string{"", "   ", "bad\nid", "bad\x7fid", strings.Repeat("a", maxRequestIDLen+1)} {
		if got := sanitizeRequestID(invalid); !uuidv4Re.MatchString(got) {
			t.Errorf("sanitizeRequestID(%q) = %q, want generated UUIDv4", invalid, got)
		}
	}
}

func httpStatusStr(v int) string {
	return strings.TrimSpace(slog.IntValue(v).String())
}

func TestRequestScopedTrustedProxiesAndDisableHeaderLogging(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	t.Run("Untrusted peer cannot spoof forwarding headers", func(t *testing.T) {
		var buf bytes.Buffer
		mw := RequestScoped(Config{
			BaseHandler:          logfmt.NewHandler(&logfmt.Options{Writer: &buf}),
			LogRequest:           true,
			DisableHeaderLogging: true,
			TrustedProxies:       trusted,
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
		req.Header.Set("X-Custom-Header", "should-not-log")
		req.Header.Set("User-Agent", "TestAgent")

		handler.ServeHTTP(httptest.NewRecorder(), req)
		out := buf.String()

		for _, want := range []string{
			"client.address=198.51.100.42",
			"server.address=example.com",
			"url.scheme=http",
			"user_agent.original=TestAgent",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("output %q missing %q", out, want)
			}
		}
		for _, forbid := range []string{"1.2.3.4", "evil.com", "http.request.header.", "should-not-log"} {
			if strings.Contains(out, forbid) {
				t.Errorf("output %q should not contain %q", out, forbid)
			}
		}
	})

	t.Run("Trusted proxy forwarding headers are honored", func(t *testing.T) {
		var buf bytes.Buffer
		mw := RequestScoped(Config{
			BaseHandler:    logfmt.NewHandler(&logfmt.Options{Writer: &buf}),
			LogRequest:     true,
			TrustedProxies: trusted,
		})
		handler := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		req := httptest.NewRequest(http.MethodGet, "http://internal:3000/blog", nil)
		req.RemoteAddr = "10.0.1.5:443"
		req.Header.Set("X-Forwarded-For", "203.0.113.10")
		req.Header.Set("X-Forwarded-Host", "dusted.codes")
		req.Header.Set("X-Forwarded-Proto", "https")

		handler.ServeHTTP(httptest.NewRecorder(), req)
		out := buf.String()

		for _, want := range []string{
			"client.address=203.0.113.10",
			"server.address=dusted.codes",
			"url.scheme=https",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("output %q missing %q", out, want)
			}
		}
	})
}
