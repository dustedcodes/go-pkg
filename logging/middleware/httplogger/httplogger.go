// Package httplogger provides HTTP middleware that attaches a request-scoped slog.Logger
// and logs completed HTTP requests with attributes following OpenTelemetry
// HTTP Server Semantic Conventions.
package httplogger

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"

	"github.com/dustedcodes/go-pkg/http/middleware/proxy"
	"github.com/dustedcodes/go-pkg/logging/slogctx"
	"go.opentelemetry.io/otel/trace"
)

const maxRequestIDLen = 128

type requestIDContextKey struct{}

// defaultExcludedHeaders are sensitive headers always excluded from request logs.
var defaultExcludedHeaders = []string{
	"authorization",
	"cookie",
	"proxy-authorization",
	"set-cookie",
	"x-api-key",
	"x-auth-token",
}

// Options holds configuration for the Middleware.
// The zero value provides safe production defaults: completed requests are logged,
// query strings and arbitrary request headers are omitted, and proxy forwarding headers
// are ignored unless TrustedProxies (or TrustAllProxies) is explicitly configured.
type Options struct {
	// BaseHandler is the base slog.Handler to use for the request logger.
	// If nil, the default logger's handler is used.
	BaseHandler slog.Handler
	// AddTrace attaches static OpenTelemetry trace_id and span_id attributes onto the
	// request-scoped logger at request start when a valid span exists in context.
	//
	// Caution: Leave false when using a context-aware handler such as logfmt.Handler
	// (which extracts the active span dynamically). Enabling AddTrace pins the initial
	// span_id for the entire request and breaks child-span correlation.
	AddTrace bool
	// DisableRequestLogging suppresses completed-request log entries while still
	// attaching the request-scoped logger and request ID to the request context.
	DisableRequestLogging bool
	// IncludeQuery determines whether to log URL query strings (disabled by default to avoid leaking secrets).
	IncludeQuery bool
	// IncludeHeaders is an explicit opt-in allowlist of request header names to log as
	// http.request.header.<name> attributes (matching OpenTelemetry semconv opt-in guidance).
	// When empty, arbitrary request headers are not logged. Sensitive headers (Authorization,
	// Cookie, Proxy-Authorization, Set-Cookie, X-API-Key, X-Auth-Token) and ExcludeHeaders
	// are always omitted.
	IncludeHeaders []string
	// ExcludeHeaders is an additional list of header names to exclude from logging
	// (sensitive headers such as Authorization and Cookie are always excluded).
	ExcludeHeaders []string
	// TrustedProxies restricts which immediate peer CIDRs are trusted for Forwarded,
	// X-Forwarded-Host, X-Forwarded-Proto, and X-Forwarded-For headers.
	// When empty (and TrustAllProxies is false), forwarding headers are ignored (fail closed).
	TrustedProxies []netip.Prefix
	// TrustAllProxies explicitly opts in to trusting proxy forwarding headers from any peer.
	// Only enable this when the service is strictly unreachable except through trusted proxies.
	TrustAllProxies bool
	// Skip optionally suppresses completed-request logging for matching requests
	// (e.g., liveness probes such as /ping or /healthz) while still attaching the logger to context.
	Skip func(r *http.Request) bool
	// WriteRequestIDHeader echoes the resolved request.id back to the caller in the
	// X-Request-ID response header when true.
	WriteRequestIDHeader bool
}

// DefaultOptions returns Options with safe production defaults.
func DefaultOptions() Options {
	return Options{}
}

// RequestIDFromContext returns the sanitized or generated request ID attached to ctx
// by Middleware. The boolean is false (and the ID "") if none is present.
func RequestIDFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	id, ok := ctx.Value(requestIDContextKey{}).(string)
	return id, ok && id != ""
}

// responseRecorder wraps an http.ResponseWriter to capture the status code and
// number of body bytes written for request logging.
type responseRecorder struct {
	http.ResponseWriter
	statusCode   int
	bytesWritten int64
	wroteHeader  bool
}

// WriteHeader records the final status code and forwards it to the underlying writer.
// Informational 1xx responses (except 101 Switching Protocols) are passed through
// without being recorded as the final status.
func (r *responseRecorder) WriteHeader(code int) {
	if r.wroteHeader {
		return
	}
	r.ResponseWriter.WriteHeader(code)
	if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
		return
	}
	r.statusCode = code
	r.wroteHeader = true
}

// Write writes b to the underlying writer, sending an implicit 200 OK header first
// if needed, and counts the bytes written.
func (r *responseRecorder) Write(b []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytesWritten += int64(n)
	return n, err
}

// Unwrap exposes the underlying http.ResponseWriter so http.ResponseController
// and optional interfaces (Flusher, Hijacker) continue to work seamlessly.
func (r *responseRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func statusLogLevel(statusCode int) slog.Level {
	switch {
	case statusCode >= http.StatusInternalServerError:
		return slog.LevelError
	case statusCode >= http.StatusBadRequest:
		return slog.LevelWarn
	default:
		return slog.LevelInfo
	}
}

func newUUIDv4() string {
	var b [16]byte
	// crypto/rand.Read never fails in Go 1.24+ (crashes unrecoverably on OS RNG failure).
	_, _ = rand.Read(b[:])
	// Set version (4) and variant (RFC 9562 / 10xx).
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80

	var dst [36]byte
	hex.Encode(dst[0:8], b[0:4])
	dst[8] = '-'
	hex.Encode(dst[9:13], b[4:6])
	dst[13] = '-'
	hex.Encode(dst[14:18], b[6:8])
	dst[18] = '-'
	hex.Encode(dst[19:23], b[8:10])
	dst[23] = '-'
	hex.Encode(dst[24:36], b[10:16])
	return string(dst[:])
}

func sanitizeRequestID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxRequestIDLen {
		return newUUIDv4()
	}
	for i := range len(s) {
		c := s[i]
		// Allow only printable non-whitespace ASCII bytes (0x21..0x7e).
		if c < 0x21 || c > 0x7e {
			return newUUIDv4()
		}
	}
	return s
}

func buildHeaderSet(headers []string) map[string]struct{} {
	if len(headers) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(headers))
	for _, h := range headers {
		if normalized := strings.ToLower(strings.TrimSpace(h)); normalized != "" {
			m[normalized] = struct{}{}
		}
	}
	return m
}

func buildExcludeMap(excludeHeaders []string) map[string]struct{} {
	m := make(map[string]struct{}, len(defaultExcludedHeaders)+len(excludeHeaders))
	for _, h := range defaultExcludedHeaders {
		m[h] = struct{}{}
	}
	for _, h := range excludeHeaders {
		m[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	return m
}

// Middleware returns an HTTP middleware that creates a request-scoped slog.Logger
// (with request.id), stores it and the request ID in the request context, and logs
// completed HTTP requests with status code, response size, and duration unless disabled.
func Middleware(opts Options) chain.Middleware {
	includeMap := buildHeaderSet(opts.IncludeHeaders)
	excludeMap := buildExcludeMap(opts.ExcludeHeaders)
	trustedProxies := slices.Clone(opts.TrustedProxies)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				ctx := r.Context()

				// Parse a sanitized X-Request-ID header or generate a new UUID.
				requestID := sanitizeRequestID(r.Header.Get("X-Request-ID"))
				if opts.WriteRequestIDHeader {
					w.Header().Set("X-Request-ID", requestID)
				}

				var handler slog.Handler
				if opts.BaseHandler != nil {
					handler = opts.BaseHandler
				} else {
					handler = slog.Default().Handler()
				}

				// Create a request-scoped handler with request ID.
				reqHandler := handler.WithAttrs(
					[]slog.Attr{slog.String("request.id", requestID)})

				// Add trace IDs if requested and available.
				if opts.AddTrace {
					span := trace.SpanFromContext(ctx).SpanContext()
					if span.IsValid() {
						reqHandler = reqHandler.WithAttrs([]slog.Attr{
							slog.String("trace_id", span.TraceID().String()),
							slog.String("span_id", span.SpanID().String()),
						})
					}
				}

				// Create a request-scoped logger and add it + request ID to the request context.
				logger := slog.New(reqHandler)
				ctx = context.WithValue(ctx, requestIDContextKey{}, requestID)
				ctx = slogctx.WithLogger(ctx, logger)
				r = r.WithContext(ctx)

				if opts.DisableRequestLogging || (opts.Skip != nil && opts.Skip(r)) {
					next.ServeHTTP(w, r)
					return
				}

				start := time.Now()
				rec := &responseRecorder{
					ResponseWriter: w,
					statusCode:     http.StatusOK,
				}

				next.ServeHTTP(rec, r)

				level := statusLogLevel(rec.statusCode)
				if !logger.Enabled(ctx, level) {
					return
				}

				attrs := requestAttributesWithOptions(r, attrOptions{
					includeMap:      includeMap,
					excludeMap:      excludeMap,
					includeQuery:    opts.IncludeQuery,
					trustedProxies:  trustedProxies,
					trustAllProxies: opts.TrustAllProxies,
				})
				attrs = append(attrs,
					slog.Int("http.response.status_code", rec.statusCode),
					slog.Int64("http.response.body.size", rec.bytesWritten),
					slog.Duration("http.server.request.duration", time.Since(start)),
				)
				logger.LogAttrs(ctx, level, "HTTP request completed", attrs...)
			},
		)
	}
}

type attrOptions struct {
	includeMap      map[string]struct{}
	excludeMap      map[string]struct{}
	includeQuery    bool
	trustedProxies  []netip.Prefix
	trustAllProxies bool
}

func parseAllForwarded(values []string) []ForwardedElement {
	var all []ForwardedElement
	for _, v := range values {
		all = append(all, ParseForwarded(v)...)
	}
	return all
}

func selectClientFromForwarded(elements []ForwardedElement, trustedProxies []netip.Prefix) string {
	var firstFor string
	for _, elem := range slices.Backward(elements) {
		f := strings.TrimSpace(elem.For)
		if f == "" {
			continue
		}
		firstFor = f
		if !proxy.IsTrustedPeer(f, trustedProxies) {
			return f
		}
	}
	return firstFor
}

func lastForwardedHost(elements []ForwardedElement) string {
	for _, elem := range slices.Backward(elements) {
		if h := strings.TrimSpace(elem.Host); h != "" {
			return h
		}
	}
	return ""
}

func lastForwardedProto(elements []ForwardedElement) string {
	for _, elem := range slices.Backward(elements) {
		if p := strings.TrimSpace(elem.Proto); p != "" {
			return p
		}
	}
	return ""
}

func lastHeaderToken(values []string) string {
	var last string
	for _, headerVal := range values {
		for part := range strings.SplitSeq(headerVal, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				last = trimmed
			}
		}
	}
	return last
}

func requestAttributesWithOptions(r *http.Request, opts attrOptions) []slog.Attr {
	// Log according to OpenTelemetry HTTP Server Semantic Conventions:
	// https://opentelemetry.io/docs/specs/semconv/http/http-spans/#http-server

	trustForwardHeaders := opts.trustAllProxies || proxy.IsTrustedRequest(r, opts.trustedProxies)

	// Handle Forwarded header (RFC 7239) when forwarding headers are trusted.
	var forwarded []ForwardedElement
	if trustForwardHeaders {
		forwarded = parseAllForwarded(r.Header.Values("Forwarded"))
	}

	// Determine Host and Port
	// Priority: Forwarded > X-Forwarded-Host > Host header
	host := ""
	port := -1

	if fwdHost := lastForwardedHost(forwarded); fwdHost != "" {
		host, port = splitHostPort(fwdHost)
	}

	if host == "" {
		if trustForwardHeaders {
			host, port = firstHostPort(
				lastHeaderToken(r.Header.Values("X-Forwarded-Host")),
				r.Host,
			)
		} else {
			host, port = splitHostPort(r.Host)
		}
	}

	// Determine Scheme
	// Priority: Forwarded > X-Forwarded-Proto > TLS > Default (http)
	scheme := lastForwardedProto(forwarded)
	if scheme == "" && trustForwardHeaders {
		scheme = lastHeaderToken(r.Header.Values("X-Forwarded-Proto"))
	}
	if scheme == "" {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}

	// Infer port from scheme if missing
	if port == -1 {
		switch strings.ToLower(scheme) {
		case "https":
			port = 443
		case "http":
			port = 80
		}
	}

	// Determine Client Address
	// Priority: Forwarded > X-Forwarded-For (right-to-left skipping trusted proxies) > RemoteAddr
	clientAddress := ""
	clientPort := -1

	if fwdFor := selectClientFromForwarded(forwarded, opts.trustedProxies); fwdFor != "" {
		clientAddress, clientPort = splitHostPort(fwdFor)
	}

	if clientAddress == "" {
		if trustForwardHeaders {
			var xffClient string
			if addr := proxy.ClientIPFromXFF(r.Header.Values("X-Forwarded-For"), opts.trustedProxies); addr.IsValid() {
				xffClient = addr.String()
			}
			clientAddress, clientPort = firstHostPort(xffClient, r.RemoteAddr)
		} else {
			clientAddress, clientPort = splitHostPort(r.RemoteAddr)
		}
	}

	networkProtocol := "http"
	networkProtocolVersion := fmt.Sprintf("%d.%d", r.ProtoMajor, r.ProtoMinor)
	if protoName, protoVersion, ok := strings.Cut(r.Proto, "/"); ok {
		networkProtocol = strings.ToLower(protoName)
		networkProtocolVersion = protoVersion
	}

	var urlPath, urlQuery string
	if r.URL != nil {
		urlPath = r.URL.Path
		urlQuery = r.URL.RawQuery
	}

	requestAttrs := make([]slog.Attr, 0, 16)
	if host != "" {
		requestAttrs = append(requestAttrs, slog.String("server.address", host))
	}
	if port != -1 {
		requestAttrs = append(requestAttrs, slog.Int("server.port", port))
	}
	requestAttrs = append(requestAttrs,
		slog.String("network.protocol.name", networkProtocol),
		slog.String("network.protocol.version", networkProtocolVersion),
		slog.String("http.request.method", r.Method),
		slog.String("url.path", urlPath),
		slog.String("url.scheme", scheme),
	)
	if r.ContentLength >= 0 {
		requestAttrs = append(requestAttrs, slog.Int64("http.request.body.size", r.ContentLength))
	}
	if ua := r.UserAgent(); ua != "" {
		requestAttrs = append(requestAttrs, slog.String("user_agent.original", ua))
	}
	if clientAddress != "" {
		requestAttrs = append(requestAttrs, slog.String("client.address", clientAddress))
	}
	if clientPort != -1 {
		requestAttrs = append(requestAttrs, slog.Int("client.port", clientPort))
	}
	if opts.includeQuery && urlQuery != "" {
		requestAttrs = append(requestAttrs, slog.String("url.query", urlQuery))
	}

	if peer := proxy.PeerAddr(r); peer.Addr().IsValid() {
		requestAttrs = append(requestAttrs, slog.String("network.peer.address", peer.Addr().String()))
		if peer.Port() != 0 {
			requestAttrs = append(requestAttrs, slog.Int("network.peer.port", int(peer.Port())))
		}
	}

	// Log explicitly opted-in request headers in deterministic order (excluding sensitive headers).
	if len(opts.includeMap) > 0 {
		for _, name := range slices.Sorted(maps.Keys(r.Header)) {
			lowerName := strings.ToLower(name)
			if _, included := opts.includeMap[lowerName]; !included {
				continue
			}
			if _, excluded := opts.excludeMap[lowerName]; excluded {
				continue
			}
			// Join multiple header values with a comma, as per RFC 9110.
			joinedValues := strings.Join(r.Header[name], ",")
			attrKey := fmt.Sprintf("http.request.header.%s", lowerName)
			requestAttrs = append(requestAttrs, slog.String(attrKey, joinedValues))
		}
	}

	return requestAttrs
}

// splitHostPort splits a network address hostport of the form "host",
// "host%zone", "[host]", "[host%zone]", "host:port", "host%zone:port",
// "[host]:port", "[host%zone]:port", bare IPv6, or ":port" into host and port.
//
// An empty host is returned if it is not provided or unparsable. A negative
// port is returned if it is not provided or unparsable.
func splitHostPort(hostport string) (host string, port int) {
	if hostport == "" {
		return "", -1
	}

	// Handle bare IPv4 or IPv6 addresses without a port (e.g. from X-Forwarded-For).
	if addr, err := netip.ParseAddr(hostport); err == nil {
		return addr.String(), -1
	}

	if !strings.Contains(hostport, ":") {
		return hostport, -1
	}

	if strings.HasPrefix(hostport, "[") {
		addrEnd := strings.LastIndex(hostport, "]")
		if addrEnd < 0 {
			return "", -1
		}
		if !strings.Contains(hostport[addrEnd:], ":") {
			return hostport[1:addrEnd], -1
		}
	}

	h, pStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return "", -1
	}

	p, err := strconv.ParseUint(pStr, 10, 16)
	if err != nil {
		return h, -1
	}
	return h, int(p)
}

// firstHostPort returns the host and port from the first source with a non-empty host.
func firstHostPort(source ...string) (host string, port int) {
	for _, hostport := range source {
		host, port = splitHostPort(hostport)
		if host != "" {
			break
		}
	}
	return host, port
}
