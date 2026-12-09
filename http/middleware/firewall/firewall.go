// Package firewall provides HTTP middleware for request size limiting, CIDR allowlisting,
// and Host header allowlisting.
package firewall

import (
	"net/http"
	"net/netip"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"

	"github.com/dustedcodes/go-pkg/internal/netutil"
)

// LimitRequestSize caps the size of incoming request bodies using http.MaxBytesReader.
// Negative maxSize values are clamped to 0 (rejecting any non-empty body).
func LimitRequestSize(
	maxSize int64,
) chain.Middleware {
	limit := max(maxSize, 0)
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if r.Body == nil {
					r.Body = http.NoBody
				}
				r.Body = http.MaxBytesReader(w, r.Body, limit)
				next.ServeHTTP(w, r)
			})
	}
}

// AllowPrefixes allows requests only when the client IP (r.RemoteAddr) falls within
// one of the allowed CIDR prefixes. It fails closed when allowed is empty.
// If onDeny is nil, HTTP 403 Forbidden is returned.
func AllowPrefixes(
	allowed []netip.Prefix,
	onDeny http.Handler,
) chain.Middleware {
	prefixes := netutil.NormalizePrefixes(allowed)

	deny := onDeny
	if deny == nil {
		deny = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		})
	}

	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if len(prefixes) == 0 {
					deny.ServeHTTP(w, r)
					return
				}
				requestIP, ok := netutil.ParseAddr(r.RemoteAddr)
				if !ok {
					deny.ServeHTTP(w, r)
					return
				}
				for _, p := range prefixes {
					if p.Contains(requestIP) {
						next.ServeHTTP(w, r)
						return
					}
				}
				deny.ServeHTTP(w, r)
			})
	}
}

// AllowHosts allows requests only when the Host header matches one of allowedHosts
// (case-insensitive). An entry without a port ("example.com") matches requests on any
// port ("example.com:8080"), while an entry with a port ("example.com:8443") only matches
// that exact port. It fails closed when allowedHosts contains no non-empty entries.
// If onDeny is nil, HTTP 421 Misdirected Request is returned.
func AllowHosts(
	allowedHosts []string,
	onDeny http.Handler,
) chain.Middleware {
	allowed := make(map[string]struct{}, len(allowedHosts))
	for _, host := range allowedHosts {
		if normalized := netutil.NormalizeHost(host); normalized != "" {
			allowed[normalized] = struct{}{}
		}
	}

	deny := onDeny
	if deny == nil {
		deny = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, http.StatusText(http.StatusMisdirectedRequest), http.StatusMisdirectedRequest)
		})
	}

	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if len(allowed) == 0 {
					deny.ServeHTTP(w, r)
					return
				}
				if _, ok := netutil.LookupHost(allowed, r.Host); ok {
					next.ServeHTTP(w, r)
					return
				}
				deny.ServeHTTP(w, r)
			})
	}
}
