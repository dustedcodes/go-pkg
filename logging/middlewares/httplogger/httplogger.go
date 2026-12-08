// Package httplogger provides HTTP middleware that attaches a request-scoped slog.Logger
// and optionally logs completed HTTP requests with attributes following OpenTelemetry
// HTTP Server Semantic Conventions.
package httplogger

import (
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

	"github.com/dustedcodes/go-pkg/logging/slogctx"
	"go.opentelemetry.io/otel/trace"
)

const maxRequestIDLen = 128

// defaultExcludedHeaders are sensitive headers excluded from request logs by default.
var defaultExcludedHeaders = []string{
	"authorization",
	"cookie",
	"proxy-authorization",
	"set-cookie",
	"x-api-key",
	"x-auth-token",
}

// Config holds configuration for the RequestScoped middleware.
type Config struct {
	// BaseHandler is the base slog.Handler to use for the request logger.
	// If nil, the default logger's handler is used.
	BaseHandler slog.Handler
	// AddTrace attaches OpenTelemetry trace_id and span_id attributes onto the
	// request-scoped logger when a valid span exists in the request context.
	// When using a context-aware handler such as logfmt.Handler (which extracts
	// trace context automatically), this can be left false.
	AddTrace bool
	// LogRequest logs completed HTTP requests with request metadata, response status
	// code, response body size, and duration. Status codes >= 500 log at ERROR,
	// >= 400 log at WARN, and all others log at INFO.
	LogRequest bool
	// IncludeQuery determines whether to log URL query strings (disabled by default to avoid leaking secrets).
	IncludeQuery bool
	// ExcludeHeaders is an additional list of header names to exclude from logging
	// (sensitive headers such as Authorization and Cookie are always excluded by default).
	ExcludeHeaders []string
	// DisableHeaderLogging omits individual http.request.header.* attributes from completed
	// request logs while preserving standard semantic convention fields (user_agent.original, etc.).
	DisableHeaderLogging bool
	// TrustedProxies restricts which immediate peer CIDRs are trusted for Forwarded,
	// X-Forwarded-Host, X-Forwarded-Proto, X-Real-IP, and X-Forwarded-For headers when
	// extracting request log attributes. When empty, forwarding headers are parsed as before.
	TrustedProxies []netip.Prefix
}

type responseRecorder struct {
	http.ResponseWriter
	statusCode   int
	bytesWritten int64
	wroteHeader  bool
}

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

func (r *responseRecorder) Write(b []byte) (int, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytesWritten += int64(n)
	return n, err
}

// Unwrap returns the underlying http.ResponseWriter so http.ResponseController
// and optional interfaces (http.Flusher, http.Hijacker) continue to work.
func (r *responseRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func buildExcludeMap(excludeHeaders []string) map[string]struct{} {
	excludeMap := make(map[string]struct{}, len(defaultExcludedHeaders)+len(excludeHeaders))
	for _, h := range defaultExcludedHeaders {
		excludeMap[h] = struct{}{}
	}
	for _, h := range excludeHeaders {
		excludeMap[strings.ToLower(h)] = struct{}{}
	}
	return excludeMap
}

func newUUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Errorf("httplogger: reading random bytes for UUID: %w", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40 // Version 4
	b[8] = (b[8] & 0x3f) | 0x80 // Variant RFC 9562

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
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxRequestIDLen {
		return newUUIDv4()
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return newUUIDv4()
		}
	}
	return raw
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

// RequestScoped creates a middleware that adds a request-scoped logger to the context
// and optionally logs completed HTTP requests with status code, response size, and duration.
func RequestScoped(cfg Config) func(http.Handler) http.Handler {
	excludeMap := buildExcludeMap(cfg.ExcludeHeaders)
	trustedProxies := slices.Clone(cfg.TrustedProxies)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				ctx := r.Context()

				// Parse a sanitized X-Request-ID header or generate a new UUID.
				requestID := sanitizeRequestID(r.Header.Get("X-Request-ID"))

				var handler slog.Handler
				if cfg.BaseHandler != nil {
					handler = cfg.BaseHandler
				} else {
					handler = slog.Default().Handler()
				}

				// Create a request-scoped handler with request ID.
				reqHandler := handler.WithAttrs(
					[]slog.Attr{slog.String("request.id", requestID)})

				// Add trace IDs if requested and available.
				if cfg.AddTrace {
					span := trace.SpanFromContext(ctx).SpanContext()
					if span.IsValid() {
						reqHandler = reqHandler.WithAttrs([]slog.Attr{
							slog.String("trace_id", span.TraceID().String()),
							slog.String("span_id", span.SpanID().String()),
						})
					}
				}

				// Create a request-scoped logger and add it to the request context.
				logger := slog.New(reqHandler)
				ctx = slogctx.WithLogger(ctx, logger)
				r = r.WithContext(ctx)

				if !cfg.LogRequest {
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
					excludeMap:           excludeMap,
					includeQuery:         cfg.IncludeQuery,
					disableHeaderLogging: cfg.DisableHeaderLogging,
					trustedProxies:       trustedProxies,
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
	excludeMap           map[string]struct{}
	includeQuery         bool
	disableHeaderLogging bool
	trustedProxies       []netip.Prefix
}

func isTrustedPeer(remoteAddr string, trustedProxies []netip.Prefix) bool {
	if len(trustedProxies) == 0 {
		return true
	}
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range trustedProxies {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// requestAttributes extracts attributes from the HTTP request following
// OpenTelemetry HTTP Server Semantic Conventions.
func requestAttributes(r *http.Request, excludeHeaders []string) []slog.Attr {
	return requestAttributesWithOptions(r, attrOptions{
		excludeMap: buildExcludeMap(excludeHeaders),
	})
}

func requestAttributesWithOptions(r *http.Request, opts attrOptions) []slog.Attr {
	// Log according to OpenTelemetry HTTP Server Semantic Conventions:
	// https://opentelemetry.io/docs/specs/semconv/http/http-spans/#http-server

	trustForwardHeaders := isTrustedPeer(r.RemoteAddr, opts.trustedProxies)

	// Handle Forwarded header (RFC 7239) when forwarding headers are trusted.
	var forwarded []ForwardedElement
	if trustForwardHeaders {
		forwarded = ParseForwarded(r.Header.Get("Forwarded"))
	}

	// Determine Host and Port
	// Priority: Forwarded > X-Forwarded-Host > Host header
	host := ""
	port := -1

	if len(forwarded) > 0 && forwarded[0].Host != "" {
		host, port = splitHostPort(forwarded[0].Host)
	}

	if host == "" {
		if trustForwardHeaders {
			host, port = firstHostPort(
				r.Header.Get("X-Forwarded-Host"),
				r.Host,
			)
		} else {
			host, port = splitHostPort(r.Host)
		}
	}

	// Determine Scheme
	// Priority: Forwarded > X-Forwarded-Proto > TLS > Default (http)
	scheme := ""
	if len(forwarded) > 0 && forwarded[0].Proto != "" {
		scheme = forwarded[0].Proto
	}
	if scheme == "" && trustForwardHeaders {
		scheme = r.Header.Get("X-Forwarded-Proto")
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
	// Priority: Forwarded > X-Real-IP > X-Forwarded-For > RemoteAddr
	clientAddress := ""
	clientPort := -1

	if len(forwarded) > 0 && forwarded[0].For != "" {
		clientAddress, clientPort = splitHostPort(forwarded[0].For)
	}

	if clientAddress == "" {
		if trustForwardHeaders {
			clientAddress, clientPort = firstHostPort(
				r.Header.Get("X-Real-IP"),
				parseXForwardedFor(strings.Join(r.Header.Values("X-Forwarded-For"), ",")),
				r.RemoteAddr,
			)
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
		slog.String("url.path", r.URL.Path),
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
	if opts.includeQuery && r.URL.RawQuery != "" {
		requestAttrs = append(requestAttrs, slog.String("url.query", r.URL.RawQuery))
	}

	peer, peerPort := splitHostPort(r.RemoteAddr)
	if peer != "" {
		requestAttrs = append(requestAttrs, slog.String("network.peer.address", peer))
		if peerPort != -1 {
			requestAttrs = append(requestAttrs, slog.Int("network.peer.port", peerPort))
		}
	}

	// Add non-excluded request headers in deterministic order unless disabled.
	if !opts.disableHeaderLogging {
		for _, name := range slices.Sorted(maps.Keys(r.Header)) {
			lowerName := strings.ToLower(name)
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

// firstHostPort returns the host and port from the first non-empty source.
func firstHostPort(source ...string) (host string, port int) {
	for _, hostport := range source {
		host, port = splitHostPort(hostport)
		if host != "" || port > 0 {
			break
		}
	}
	return host, port
}

// parseXForwardedFor extracts the first IP address from an X-Forwarded-For header value.
func parseXForwardedFor(xForwardedFor string) string {
	if first, _, found := strings.Cut(xForwardedFor, ","); found {
		xForwardedFor = first
	}
	return strings.TrimSpace(xForwardedFor)
}
