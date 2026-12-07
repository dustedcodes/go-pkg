// Package proxy provides HTTP middleware for extracting client IP and scheme behind reverse proxies.
//
// Security note: Prefer GetRealIPFromTrusted and ForwardedHeadersFromTrusted with an explicit
// list of trusted proxy CIDRs so that untrusted clients cannot spoof forwarding headers.
package proxy

import (
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

const https = "https"

func isTrustedPeer(remoteAddr string, trustedProxies []netip.Prefix) bool {
	if len(trustedProxies) == 0 {
		return false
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

// GetRealIP inspects headersToCheck in order and sets r.RemoteAddr to the first valid
// IP address found. Only use this behind a trusted reverse proxy that controls these headers;
// prefer GetRealIPFromTrusted to enforce a trusted proxy CIDR allowlist.
func GetRealIP(headersToCheck ...string) func(http.Handler) http.Handler {
	return getRealIP(nil, false, headersToCheck...)
}

// GetRealIPFromTrusted inspects headersToCheck in order and sets r.RemoteAddr to the first
// valid IP address found, ONLY when the immediate peer (r.RemoteAddr) is within trustedProxies.
// If trustedProxies is empty, forwarding headers are never trusted.
func GetRealIPFromTrusted(
	trustedProxies []netip.Prefix,
	headersToCheck ...string,
) func(http.Handler) http.Handler {
	return getRealIP(slices.Clone(trustedProxies), true, headersToCheck...)
}

func getRealIP(
	trustedProxies []netip.Prefix,
	enforceTrusted bool,
	headersToCheck ...string,
) func(http.Handler) http.Handler {
	headers := slices.Clone(headersToCheck)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if enforceTrusted && !isTrustedPeer(r.RemoteAddr, trustedProxies) {
					next.ServeHTTP(w, r)
					return
				}
				for _, headerName := range headers {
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
// spoofed values prepended by the caller are ignored. Prefer ForwardedHeadersFromTrusted
// to also verify that the immediate peer belongs to a trusted proxy CIDR.
func ForwardedHeaders(proxyCount int) func(http.Handler) http.Handler {
	return forwardedHeaders(nil, false, proxyCount)
}

// ForwardedHeadersFromTrusted behaves like ForwardedHeaders, except X-Forwarded-For
// and X-Forwarded-Proto are ONLY honored when the immediate peer (r.RemoteAddr) is
// within trustedProxies. If trustedProxies is empty, forwarding headers are ignored.
func ForwardedHeadersFromTrusted(
	trustedProxies []netip.Prefix,
	proxyCount int,
) func(http.Handler) http.Handler {
	return forwardedHeaders(slices.Clone(trustedProxies), true, proxyCount)
}

func forwardedHeaders(
	trustedProxies []netip.Prefix,
	enforceTrusted bool,
	proxyCount int,
) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				// Populate the URL object for later handlers.
				r.URL.Scheme = "http"
				r.URL.Host = r.Host
				if r.TLS != nil && strings.HasPrefix(r.Proto, "HTTP") {
					r.URL.Scheme = https
				}

				// Skip if no trusted proxies are configured or peer is untrusted.
				if proxyCount <= 0 || (enforceTrusted && !isTrustedPeer(r.RemoteAddr, trustedProxies)) {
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
