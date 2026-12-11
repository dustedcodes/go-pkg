// Package firewall provides HTTP middleware for request body limiting, CIDR allowlisting,
// and Host header allowlisting.
package firewall

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"

	"github.com/dustedcodes/go-pkg/internal/netutil"
)

// ErrInvalidHost is returned by AllowHosts when an entry is not a valid host or host:port
// (for example "https://example.com" or "example.com/"). The error identifies the entry's
// position but does not echo its raw value.
var ErrInvalidHost = errors.New("firewall: invalid allowed host")

// statusHandler responds with code and its status text.
func statusHandler(code int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, http.StatusText(code), code)
	})
}

// denyAll returns a middleware that sends every request to deny.
func denyAll(deny http.Handler) chain.Middleware {
	return func(http.Handler) http.Handler { return deny }
}

// orNotFound returns next, or http.NotFoundHandler when next is nil.
func orNotFound(next http.Handler) http.Handler {
	if next == nil {
		return http.NotFoundHandler()
	}
	return next
}

// LimitRequestBody caps the size of incoming request bodies at maxBytes. Requests whose
// declared Content-Length exceeds maxBytes are rejected with 413 Request Entity Too Large
// before reaching next; other bodies (e.g. chunked) are wrapped in http.MaxBytesReader, so
// reads past the limit fail with *http.MaxBytesError and handlers must check read errors.
// Negative maxBytes values are clamped to 0 (rejecting any non-empty body).
func LimitRequestBody(maxBytes int64) chain.Middleware {
	limit := max(maxBytes, 0)
	tooLarge := statusHandler(http.StatusRequestEntityTooLarge)
	return func(next http.Handler) http.Handler {
		next = orNotFound(next)
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if r.ContentLength > limit {
					tooLarge.ServeHTTP(w, r)
					return
				}
				if r.Body == nil {
					r.Body = http.NoBody
				}
				r.Body = http.MaxBytesReader(w, r.Body, limit)
				next.ServeHTTP(w, r)
			})
	}
}

// AllowPrefixes allows requests only when the client IP (r.RemoteAddr) falls within
// one of the allowed CIDR prefixes. It fails closed when allowed holds no valid prefix.
// If onDeny is nil, HTTP 403 Forbidden is returned.
func AllowPrefixes(
	allowed []netip.Prefix,
	onDeny http.Handler,
) chain.Middleware {
	prefixes := netutil.NormalizePrefixes(allowed)
	deny := onDeny
	if deny == nil {
		deny = statusHandler(http.StatusForbidden)
	}
	if len(prefixes) == 0 {
		return denyAll(deny)
	}

	return func(next http.Handler) http.Handler {
		next = orNotFound(next)
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if requestIP, ok := netutil.ParseAddr(r.RemoteAddr); ok {
					for _, p := range prefixes {
						if p.Contains(requestIP) {
							next.ServeHTTP(w, r)
							return
						}
					}
				}
				deny.ServeHTTP(w, r)
			})
	}
}

// AllowHosts allows requests only when the Host header matches one of allowedHosts
// (case-insensitive). An entry without a port ("example.com") matches requests on any
// port ("example.com:8080"), while an entry with a port ("example.com:8443") only matches
// that exact port. Blank entries are skipped, and the middleware fails closed when no
// entries remain. If onDeny is nil, HTTP 421 Misdirected Request is returned.
//
// An entry that is not a valid host or host:port (a scheme, path, whitespace, or invalid
// character) returns an error wrapping ErrInvalidHost. The middleware returned alongside
// that error denies every request, so a caller that ignores the error still fails closed.
func AllowHosts(
	allowedHosts []string,
	onDeny http.Handler,
) (chain.Middleware, error) {
	deny := onDeny
	if deny == nil {
		deny = statusHandler(http.StatusMisdirectedRequest)
	}

	allowed := make(map[string]struct{}, len(allowedHosts))
	for i, host := range allowedHosts {
		normalized := netutil.NormalizeHost(host)
		if normalized == "" {
			continue
		}
		if !netutil.IsValidHost(normalized) {
			return denyAll(deny), fmt.Errorf("%w at index %d", ErrInvalidHost, i)
		}
		allowed[normalized] = struct{}{}
	}
	if len(allowed) == 0 {
		return denyAll(deny), nil
	}

	return func(next http.Handler) http.Handler {
		next = orNotFound(next)
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if _, ok := netutil.MatchHost(allowed, r.Host); ok {
					next.ServeHTTP(w, r)
					return
				}
				deny.ServeHTTP(w, r)
			})
	}, nil
}
