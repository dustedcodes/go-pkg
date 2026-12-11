// Package requestlog provides HTTP middleware that attaches a request-scoped
// slog.Logger and request ID to every request and logs completed requests with
// attributes following the OpenTelemetry HTTP Server Semantic Conventions.
package requestlog

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"
	"github.com/dustedcodes/go-pkg/http/middleware/proxy"
	"github.com/dustedcodes/go-pkg/internal/netutil"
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
// and query strings and arbitrary request headers are omitted.
//
// Middleware logs the request's already-resolved client address (r.RemoteAddr), scheme
// (r.URL.Scheme or r.TLS), server host (r.URL.Host or r.Host), and original immediate TCP
// peer (proxy.PeerAddr). It never inspects Forwarded or X-Forwarded-* headers directly;
// when running behind reverse proxies, mount http/middleware/proxy (ForwardedHeadersFromTrusted
// or RealIPFromTrusted) earlier in the middleware chain so proxy trust is configured once.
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
	// Skip optionally suppresses completed-request logging for matching requests
	// (e.g., liveness probes such as /ping or /healthz) while still attaching the logger to context.
	Skip func(r *http.Request) bool
	// WriteRequestIDHeader echoes the resolved request.id back to the caller in the
	// X-Request-ID response header when true.
	WriteRequestIDHeader bool
	// TrustedProxies lists the CIDRs of reverse proxies (such as your ingress) whose
	// X-Request-ID header is honoured. Requests from any other peer, including all
	// requests when TrustedProxies is empty, get a freshly generated request ID, so
	// clients cannot choose or collide request IDs. The original TCP peer is checked
	// via proxy.IsTrustedRequest, so this works whether or not http/middleware/proxy
	// runs earlier in the chain.
	TrustedProxies []netip.Prefix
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

// ReadFrom copies src to the underlying writer, counting the bytes written, so
// io.Copy (and http.ServeContent) can still use the writer's ReadFrom, e.g.
// sendfile on a *net.TCPConn.
func (r *responseRecorder) ReadFrom(src io.Reader) (int64, error) {
	if !r.wroteHeader {
		r.WriteHeader(http.StatusOK)
	}
	n, err := io.Copy(r.ResponseWriter, src)
	r.bytesWritten += n
	return n, err
}

// FlushError forwards Flush via http.ResponseController and records an implicit
// 200 OK header if the underlying writer supports flushing and no final status
// has been written yet.
func (r *responseRecorder) FlushError() error {
	err := http.NewResponseController(r.ResponseWriter).Flush()
	if !errors.Is(err, http.ErrNotSupported) && !r.wroteHeader {
		r.statusCode = http.StatusOK
		r.wroteHeader = true
	}
	return err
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

// resolveRequestID returns the request's X-Request-ID when the peer is a trusted proxy
// and the value is printable non-whitespace ASCII of at most maxRequestIDLen
// bytes; otherwise it generates a new UUIDv4.
func resolveRequestID(r *http.Request, trustedProxies []netip.Prefix) string {
	if len(trustedProxies) == 0 || !proxy.IsTrustedRequest(r, trustedProxies) {
		return newUUIDv4()
	}
	return sanitizeRequestID(r.Header.Get("X-Request-ID"))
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
//
// A request whose handler panics is still logged (at Error level with status 500,
// or the status already written, and error.type=panic) before the panic continues
// to an outer recoverer. Requests aborted with http.ErrAbortHandler are logged with
// error.type=aborted at the level of their status.
func Middleware(opts Options) chain.Middleware {
	includeMap := buildHeaderSet(opts.IncludeHeaders)
	excludeMap := buildExcludeMap(opts.ExcludeHeaders)
	trustedProxies := netutil.NormalizePrefixes(opts.TrustedProxies)
	attrOpts := attrOptions{
		includeMap:   includeMap,
		excludeMap:   excludeMap,
		includeQuery: opts.IncludeQuery,
	}

	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				ctx := r.Context()

				// Honour X-Request-ID from trusted proxies only; otherwise generate a UUID.
				requestID := resolveRequestID(r, trustedProxies)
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

				defer func() {
					p := recover()
					if p == nil {
						return
					}
					status, level, errorType := rec.statusCode, statusLogLevel(rec.statusCode), "aborted"
					if err, ok := p.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
						if !rec.wroteHeader {
							status = http.StatusInternalServerError
						}
						level, errorType = slog.LevelError, "panic"
					}
					logCompleted(ctx, logger, level, r, attrOpts, status, rec.bytesWritten, start,
						slog.String("error.type", errorType))
					panic(p)
				}()

				next.ServeHTTP(rec, r)
				logCompleted(ctx, logger, statusLogLevel(rec.statusCode), r, attrOpts,
					rec.statusCode, rec.bytesWritten, start)
			},
		)
	}
}

// logCompleted writes the completed-request log entry when level is enabled.
func logCompleted(
	ctx context.Context,
	logger *slog.Logger,
	level slog.Level,
	r *http.Request,
	opts attrOptions,
	status int,
	bodySize int64,
	start time.Time,
	extra ...slog.Attr,
) {
	if !logger.Enabled(ctx, level) {
		return
	}
	attrs := requestAttributesWithOptions(r, opts)
	attrs = append(attrs,
		slog.Int("http.response.status_code", status),
		slog.Int64("http.response.body.size", bodySize),
		slog.Duration("http.server.request.duration", time.Since(start)),
	)
	attrs = append(attrs, extra...)
	logger.LogAttrs(ctx, level, "HTTP request completed", attrs...)
}

type attrOptions struct {
	includeMap   map[string]struct{}
	excludeMap   map[string]struct{}
	includeQuery bool
}

func requestAttributesWithOptions(r *http.Request, opts attrOptions) []slog.Attr {
	// Log according to OpenTelemetry HTTP Server Semantic Conventions:
	// https://opentelemetry.io/docs/specs/semconv/http/http-spans/#http-server

	var urlHost, urlScheme, urlPath, urlQuery string
	if r.URL != nil {
		urlHost = r.URL.Host
		urlScheme = strings.ToLower(strings.TrimSpace(r.URL.Scheme))
		urlPath = r.URL.Path
		urlQuery = r.URL.RawQuery
	}

	// Determine Host and Port from resolved r.URL.Host (when populated by proxy middleware),
	// falling back to r.Host.
	host, port := firstHostPort(urlHost, r.Host)

	// Determine Scheme from resolved r.URL.Scheme (when populated by proxy middleware),
	// falling back to TLS or http.
	scheme := urlScheme
	if scheme == "" {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}

	// Infer port from scheme if missing.
	if port == -1 {
		switch scheme {
		case "https":
			port = 443
		case "http":
			port = 80
		}
	}

	// Determine Client Address from r.RemoteAddr (already rewritten by proxy middleware if mounted).
	clientAddress, clientPort := netutil.SplitHostPort(r.RemoteAddr)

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
			requestAttrs = append(requestAttrs, slog.String("http.request.header."+lowerName, joinedValues))
		}
	}

	return requestAttrs
}

// firstHostPort returns the host and port from the first source with a non-empty host.
func firstHostPort(source ...string) (host string, port int) {
	for _, hostport := range source {
		host, port = netutil.SplitHostPort(hostport)
		if host != "" {
			break
		}
	}
	return host, port
}
