// Package httplogger provides HTTP middleware that attaches a request-scoped slog.Logger
// and optionally logs HTTP request attributes following OpenTelemetry Semantic Conventions.
package httplogger

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/dustedcodes/go-pkg/logging/slogctx"
	"github.com/google/uuid"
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
	// AddTrace determines whether to add trace IDs to the logger.
	AddTrace bool
	// LogRequest determines whether to log HTTP request metadata.
	LogRequest bool
	// IncludeQuery determines whether to log URL query strings (disabled by default to avoid leaking secrets).
	IncludeQuery bool
	// ExcludeHeaders is an additional list of header names to exclude from logging
	// (sensitive headers such as Authorization and Cookie are always excluded by default).
	ExcludeHeaders []string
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

func sanitizeRequestID(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxRequestIDLen {
		return uuid.NewString()
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return uuid.NewString()
		}
	}
	return raw
}

// RequestScoped creates a middleware that adds a request-scoped logger to the context.
func RequestScoped(cfg Config) func(http.Handler) http.Handler {
	excludeMap := buildExcludeMap(cfg.ExcludeHeaders)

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

				// Optionally log HTTP request metadata.
				if cfg.LogRequest {
					attrs := requestAttributesWithMap(r, excludeMap, cfg.IncludeQuery)
					logger.Info("Processing HTTP request", attrs...)
				}

				next.ServeHTTP(w, r)
			},
		)
	}
}

// requestAttributes extracts attributes from the HTTP request following
// OpenTelemetry HTTP Server Semantic Conventions.
func requestAttributes(r *http.Request, excludeHeaders []string) []any {
	return requestAttributesWithMap(r, buildExcludeMap(excludeHeaders), false)
}

func requestAttributesWithMap(r *http.Request, excludeMap map[string]struct{}, includeQuery bool) []any {
	// Log according to OpenTelemetry HTTP Server Semantic Conventions:
	// https://opentelemetry.io/docs/specs/semconv/http/http-spans/#http-server

	// Handle Forwarded header (RFC 7239)
	forwarded := ParseForwarded(r.Header.Get("Forwarded"))

	// Determine Host and Port
	// Priority: Forwarded > X-Forwarded-Host > Host header
	host := ""
	port := -1

	if len(forwarded) > 0 && forwarded[0].Host != "" {
		host, port = splitHostPort(forwarded[0].Host)
	}

	if host == "" {
		host, port = firstHostPort(
			r.Header.Get("X-Forwarded-Host"),
			r.Host,
		)
	}

	// Determine Scheme
	// Priority: Forwarded > X-Forwarded-Proto > TLS > Default (http)
	scheme := ""
	if len(forwarded) > 0 && forwarded[0].Proto != "" {
		scheme = forwarded[0].Proto
	}
	if scheme == "" {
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
		clientAddress, clientPort = firstHostPort(
			r.Header.Get("X-Real-IP"),
			parseXForwardedFor(r.Header.Get("X-Forwarded-For")),
			r.RemoteAddr,
		)
	}

	networkProtocol := "http"
	networkProtocolVersion := fmt.Sprintf("%d.%d", r.ProtoMajor, r.ProtoMinor)
	if protoName, protoVersion, ok := strings.Cut(r.Proto, "/"); ok {
		networkProtocol = strings.ToLower(protoName)
		networkProtocolVersion = protoVersion
	}

	requestAttrs := []any{
		slog.String("server.address", host),
		slog.Int("server.port", port),
		slog.String("network.protocol.name", networkProtocol),
		slog.String("network.protocol.version", networkProtocolVersion),
		slog.String("http.request.method", r.Method),
		slog.Int64("http.request.size", r.ContentLength),
		slog.String("url.path", r.URL.Path),
		slog.String("url.scheme", scheme),
		slog.String("user_agent.original", r.UserAgent()),
		slog.String("client.address", clientAddress),
	}

	if clientPort != -1 {
		requestAttrs = append(
			requestAttrs,
			slog.Int("client.port", clientPort),
		)
	}

	if includeQuery && r.URL.RawQuery != "" {
		requestAttrs = append(
			requestAttrs,
			slog.String("url.query", r.URL.RawQuery),
		)
	}

	peer, peerPort := splitHostPort(r.RemoteAddr)
	if peer != "" {
		requestAttrs = append(
			requestAttrs,
			slog.String("network.peer.address", peer),
		)

		if peerPort != -1 {
			requestAttrs = append(
				requestAttrs,
				slog.Int("network.peer.port", peerPort),
			)
		}
	}

	// Add non-excluded request headers as attributes.
	for name, values := range r.Header {
		lowerName := strings.ToLower(name)
		if _, excluded := excludeMap[lowerName]; excluded {
			continue
		}
		// Join multiple header values with a comma, as per RFC 9110.
		joinedValues := strings.Join(values, ",")
		attrKey := fmt.Sprintf("http.request.header.%s", lowerName)
		requestAttrs = append(
			requestAttrs,
			slog.String(attrKey, joinedValues),
		)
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
