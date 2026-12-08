// Package proxy provides HTTP middleware and helpers for extracting client IP,
// verifying trusted reverse proxies, and detecting HTTPS behind trusted proxies.
package proxy

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

const https = "https"

type peerAddrContextKey struct{}

// PeerAddrFromContext returns the original immediate peer address (r.RemoteAddr) captured
// before proxy middleware rewrote r.RemoteAddr to the forwarded client IP.
// Downstream middlewares such as redirect.ForceHTTPSFromTrusted use this to verify proxy
// trust even when proxy middleware runs earlier in the chain.
func PeerAddrFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	addr, ok := ctx.Value(peerAddrContextKey{}).(string)
	return addr, ok && addr != ""
}

// PeerAddr returns the original immediate peer address for r, preferring the value
// preserved in r.Context() before proxy middleware rewrote r.RemoteAddr.
func PeerAddr(r *http.Request) string {
	if r == nil {
		return ""
	}
	if orig, ok := PeerAddrFromContext(r.Context()); ok {
		return orig
	}
	return r.RemoteAddr
}

func withOriginalPeerAddr(r *http.Request) *http.Request {
	if _, ok := PeerAddrFromContext(r.Context()); ok || r.RemoteAddr == "" {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), peerAddrContextKey{}, r.RemoteAddr))
}

// ParseTrustedProxies parses a list of CIDR prefixes (e.g., "10.0.0.0/8", "fd00::/8")
// and/or bare IP addresses (e.g., "127.0.0.1", "::1") into normalized netip.Prefix values.
// Bare IPv4 addresses become /32 prefixes and bare IPv6 addresses become /128 prefixes.
func ParseTrustedProxies(entries ...string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(entries))
	for _, raw := range entries {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, fmt.Errorf("proxy: empty trusted proxy entry")
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("proxy: invalid CIDR prefix %q: %w", s, err)
			}
			prefixes = append(prefixes, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("proxy: invalid IP address %q: %w", s, err)
		}
		addr = addr.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return prefixes, nil
}

// IsTrustedPeer reports whether remoteAddr (a bare IP, bracketed IPv6, or host:port)
// falls within any prefix in trustedProxies. It fails closed when trustedProxies is empty.
func IsTrustedPeer(remoteAddr string, trustedProxies []netip.Prefix) bool {
	if len(trustedProxies) == 0 {
		return false
	}
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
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

// IsTrustedRequest reports whether the original immediate peer of r falls within trustedProxies.
// It fails closed when r is nil or trustedProxies is empty.
func IsTrustedRequest(r *http.Request, trustedProxies []netip.Prefix) bool {
	if r == nil {
		return false
	}
	return IsTrustedPeer(PeerAddr(r), trustedProxies)
}

// IsHTTPS reports whether r arrived over HTTPS — either directly via TLS or via
// X-Forwarded-Proto: https from a peer within trustedProxies.
func IsHTTPS(r *http.Request, trustedProxies []netip.Prefix) bool {
	if r == nil || !strings.HasPrefix(r.Proto, "HTTP") {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if !IsTrustedRequest(r, trustedProxies) {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), https)
}

// ClientIPFromXFF extracts the client IP from one or more X-Forwarded-For header values
// by walking right-to-left and skipping entries that fall within trustedProxies.
// If all entries are within trustedProxies, the leftmost entry is returned; if none exist, "".
func ClientIPFromXFF(xffValues []string, trustedProxies []netip.Prefix) string {
	var ips []string
	for _, headerVal := range xffValues {
		for part := range strings.SplitSeq(headerVal, ",") {
			if ip := strings.TrimSpace(part); ip != "" {
				ips = append(ips, ip)
			}
		}
	}
	if len(ips) == 0 {
		return ""
	}
	for _, ip := range slices.Backward(ips) {
		if !IsTrustedPeer(ip, trustedProxies) {
			return ip
		}
	}
	return ips[0]
}

// GetRealIPFromTrusted inspects headersToCheck in order and sets r.RemoteAddr to the first
// valid IP address found, ONLY when the immediate peer (r.RemoteAddr) is within trustedProxies.
// If trustedProxies is empty, forwarding headers are never trusted.
//
// Caution: Use this only with single-value headers overwritten by your edge proxy (such as
// "CF-Connecting-IP", "True-Client-IP", or "X-Real-IP"). Do not pass "X-Forwarded-For" here,
// because clients can prepend forged leftmost entries; use ForwardedHeadersFromTrusted instead.
func GetRealIPFromTrusted(
	trustedProxies []netip.Prefix,
	headersToCheck ...string,
) func(http.Handler) http.Handler {
	trusted := slices.Clone(trustedProxies)
	headers := slices.Clone(headersToCheck)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if !IsTrustedRequest(r, trusted) {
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
						r = withOriginalPeerAddr(r)
						r.RemoteAddr = addr.Unmap().String()
						break
					}
				}
				next.ServeHTTP(w, r)
			},
		)
	}
}

// ForwardedHeadersFromTrusted parses X-Forwarded-For and X-Forwarded-Proto headers and updates
// r.URL.Scheme, r.URL.Host, and r.RemoteAddr ONLY when the immediate peer (r.RemoteAddr) is
// within trustedProxies. If trustedProxies is empty, forwarding headers are ignored.
//
// Set proxyCount to the number of trusted proxies in front of the service so that
// spoofed values prepended by the caller are ignored. The original peer address is
// preserved in r.Context() (via PeerAddrFromContext) so downstream trusted-proxy
// middlewares such as redirect.ForceHTTPSFromTrusted compose safely in any order.
func ForwardedHeadersFromTrusted(
	trustedProxies []netip.Prefix,
	proxyCount int,
) func(http.Handler) http.Handler {
	trusted := slices.Clone(trustedProxies)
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
				if proxyCount <= 0 || !IsTrustedRequest(r, trusted) {
					next.ServeHTTP(w, r)
					return
				}

				if IsHTTPS(r, trusted) {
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
					r = withOriginalPeerAddr(r)
					r.RemoteAddr = addr.Unmap().String()
				}

				next.ServeHTTP(w, r)
			},
		)
	}
}
