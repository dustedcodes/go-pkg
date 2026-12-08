// Package firewall provides HTTP middleware for request size limiting and IP allowlisting.
package firewall

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

// LimitRequestSize caps the size of incoming request bodies using http.MaxBytesReader.
// Negative maxSize values are clamped to 0 (rejecting any non-empty body).
func LimitRequestSize(
	maxSize int64,
) func(http.Handler) http.Handler {
	limit := max(maxSize, 0)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				r.Body = http.MaxBytesReader(w, r.Body, limit)
				next.ServeHTTP(w, r)
			})
	}
}

func extractIP(remoteAddr string) (netip.Addr, bool) {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// RestrictByIP allows requests only from IP addresses present in whitelisted.
// It fails closed when whitelisted is empty. If unauthorized is nil, HTTP 403 Forbidden is returned.
func RestrictByIP(
	whitelisted []net.IP,
	unauthorized http.HandlerFunc,
) func(http.Handler) http.Handler {
	allowed := make([]netip.Addr, 0, len(whitelisted))
	for _, ip := range whitelisted {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			allowed = append(allowed, addr.Unmap())
		}
	}

	deny := unauthorized
	if deny == nil {
		deny = func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if len(allowed) == 0 {
					deny(w, r)
					return
				}
				requestIP, ok := extractIP(r.RemoteAddr)
				if !ok {
					deny(w, r)
					return
				}
				if slices.Contains(allowed, requestIP) {
					next.ServeHTTP(w, r)
					return
				}
				deny(w, r)
			})
	}
}

// RestrictByPrefix allows requests only when the client IP (r.RemoteAddr) falls within
// one of the allowed CIDR prefixes. It fails closed when allowed is empty.
// If unauthorized is nil, HTTP 403 Forbidden is returned.
func RestrictByPrefix(
	allowed []netip.Prefix,
	unauthorized http.Handler,
) func(http.Handler) http.Handler {
	prefixes := make([]netip.Prefix, 0, len(allowed))
	for _, p := range allowed {
		if p.IsValid() {
			prefixes = append(prefixes, p.Masked())
		}
	}

	deny := unauthorized
	if deny == nil {
		deny = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, http.StatusText(http.StatusForbidden), http.StatusForbidden)
		})
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if len(prefixes) == 0 {
					deny.ServeHTTP(w, r)
					return
				}
				requestIP, ok := extractIP(r.RemoteAddr)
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
// (case-insensitive). It fails closed when allowedHosts contains no non-empty entries.
// If unauthorized is nil, HTTP 421 Misdirected Request is returned.
func AllowHosts(
	allowedHosts []string,
	unauthorized http.HandlerFunc,
) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(allowedHosts))
	for _, host := range allowedHosts {
		if normalized := strings.ToLower(strings.TrimSpace(host)); normalized != "" {
			allowed[normalized] = struct{}{}
		}
	}

	deny := unauthorized
	if deny == nil {
		deny = func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, http.StatusText(http.StatusMisdirectedRequest), http.StatusMisdirectedRequest)
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if len(allowed) == 0 {
					deny(w, r)
					return
				}
				reqHost := strings.ToLower(strings.TrimSpace(r.Host))
				if _, ok := allowed[reqHost]; ok {
					next.ServeHTTP(w, r)
					return
				}
				deny(w, r)
			})
	}
}
