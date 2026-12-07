// Package proxy provides HTTP middleware for extracting client IP and scheme behind reverse proxies.
//
// Security note: Only enable these middlewares when the service sits behind a trusted
// reverse proxy that strips or overwrites client-supplied forwarding headers.
package proxy

import (
	"net/http"
	"net/netip"
	"strings"
)

const https = "https"

// GetRealIP inspects headersToCheck in order and sets r.RemoteAddr to the first valid
// IP address found. Only use this behind a trusted reverse proxy that controls these headers.
func GetRealIP(headersToCheck ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				for _, headerName := range headersToCheck {
					val := strings.TrimSpace(r.Header.Get(headerName))
					if val == "" {
						continue
					}
					// If a comma-separated header is provided, take the first entry.
					if first, _, found := strings.Cut(val, ","); found {
						val = strings.TrimSpace(first)
					}
					if addr, err := netip.ParseAddr(val); err == nil {
						r.RemoteAddr = addr.Unmap().String()
						break
					}
				}
				next.ServeHTTP(w, r)
			},
		)
	}
}

// ForwardedHeaders parses X-Forwarded-For and X-Forwarded-Proto headers and updates
// r.URL.Scheme, r.URL.Host, and r.RemoteAddr accordingly.
//
// Set proxyCount to the number of trusted proxies in front of the service so that
// spoofed values prepended by the caller are ignored. All X-Forwarded-For header
// instances are combined to prevent multi-header spoofing.
func ForwardedHeaders(proxyCount int) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				// Populate the URL object for later handlers.
				r.URL.Scheme = "http"
				r.URL.Host = r.Host
				if r.TLS != nil && strings.HasPrefix(r.Proto, "HTTP") {
					r.URL.Scheme = https
				}

				// Skip if no trusted proxies are configured.
				if proxyCount <= 0 {
					next.ServeHTTP(w, r)
					return
				}

				proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
				if strings.EqualFold(proto, https) {
					r.URL.Scheme = https
				}

				// Combine all X-Forwarded-For header values to prevent multi-header spoofing.
				xffValues := r.Header.Values("X-Forwarded-For")
				if len(xffValues) == 0 {
					next.ServeHTTP(w, r)
					return
				}

				var ips []string
				for _, headerVal := range xffValues {
					for part := range strings.SplitSeq(headerVal, ",") {
						if ip := strings.TrimSpace(part); ip != "" {
							ips = append(ips, ip)
						}
					}
				}
				if len(ips) == 0 {
					next.ServeHTTP(w, r)
					return
				}

				idx := max(len(ips)-proxyCount, 0)
				if addr, err := netip.ParseAddr(ips[idx]); err == nil {
					r.RemoteAddr = addr.Unmap().String()
				}

				next.ServeHTTP(w, r)
			},
		)
	}
}
