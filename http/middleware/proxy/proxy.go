// Package proxy provides HTTP middleware and helpers for extracting client IP,
// verifying trusted reverse proxies, and detecting HTTPS behind trusted proxies.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/dustedcodes/go-pkg/internal/netutil"
)

const https = "https"

// ErrInvalidPrefix is returned by ParseTrustedProxies when an entry is empty or is not a
// valid IP address or CIDR prefix. The error identifies the entry's position but does not
// echo its raw value.
var ErrInvalidPrefix = errors.New("proxy: invalid trusted proxy entry")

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
// Invalid or empty entries return an error wrapping ErrInvalidPrefix.
func ParseTrustedProxies(entries ...string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(entries))
	for i, raw := range entries {
		p, err := netutil.ParsePrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("%w at index %d: %w", ErrInvalidPrefix, i, err)
		}
		prefixes = append(prefixes, p)
	}
	return prefixes, nil
}

func normalizePrefixes(prefixes []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if n := netutil.NormalizePrefix(p); n.IsValid() {
			out = append(out, n)
		}
	}
	return out
}

// IsTrustedPeer reports whether remoteAddr (a bare IP, bracketed IPv6, or host:port)
// falls within any prefix in trustedProxies. It fails closed when trustedProxies is empty.
func IsTrustedPeer(remoteAddr string, trustedProxies []netip.Prefix) bool {
	if len(trustedProxies) == 0 {
		return false
	}
	addr, ok := netutil.ParseAddr(remoteAddr)
	if !ok {
		return false
	}
	for _, prefix := range trustedProxies {
		if n := netutil.NormalizePrefix(prefix); n.IsValid() && n.Contains(addr) {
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

// IsHTTPS reports whether r arrived over HTTPS — either directly via TLS or via
// the last X-Forwarded-Proto token ("https") from a peer within trustedProxies.
func IsHTTPS(r *http.Request, trustedProxies []netip.Prefix) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if !strings.HasPrefix(r.Proto, "HTTP") {
		return false
	}
	if !IsTrustedRequest(r, trustedProxies) {
		return false
	}
	return strings.EqualFold(lastHeaderToken(r.Header.Values("X-Forwarded-Proto")), https)
}

func normalizeIPToken(raw string) string {
	if addr, ok := netutil.ParseAddr(raw); ok {
		return addr.String()
	}
	return raw
}

// ClientIPFromXFF extracts the client IP from one or more X-Forwarded-For header values
// by walking right-to-left and skipping entries that fall within trustedProxies.
// Valid IP entries (including host:port and bracketed IPv6) are returned in canonical IP form.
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
			return normalizeIPToken(ip)
		}
	}
	return normalizeIPToken(ips[0])
}

// RealIPFromTrusted inspects headersToCheck in order and sets r.RemoteAddr to the
// resolved client IP ONLY when the original immediate peer (PeerAddr(r)) is within
// trustedProxies. If trustedProxies is empty, forwarding headers are never trusted.
//
// When r.RemoteAddr is updated, the original peer address is preserved in r.Context()
// (via PeerAddrFromContext) so downstream trusted-proxy middlewares compose safely in any order.
// All values for each header are combined and walked right-to-left via ClientIPFromXFF
// skipping trusted proxy prefixes, so both single-value headers (e.g., "X-Real-IP",
// "CF-Connecting-IP") and multi-value headers (e.g., "X-Forwarded-For") resist leftmost
// client IP spoofing. Once a configured header contains a non-empty value, lower-priority
// headers are not consulted even if that value is malformed.
func RealIPFromTrusted(
	trustedProxies []netip.Prefix,
	headersToCheck ...string,
) func(http.Handler) http.Handler {
	trusted := normalizePrefixes(trustedProxies)
	headers := slices.Clone(headersToCheck)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if !IsTrustedRequest(r, trusted) {
					next.ServeHTTP(w, r)
					return
				}
				for _, headerName := range headers {
					vals := r.Header.Values(headerName)
					if len(vals) == 0 {
						continue
					}
					val := ClientIPFromXFF(vals, trusted)
					if val == "" {
						continue
					}
					if addr, ok := netutil.ParseAddr(val); ok {
						r = withOriginalPeerAddr(r)
						r.RemoteAddr = addr.String()
					}
					break
				}
				next.ServeHTTP(w, r)
			},
		)
	}
}

// ForwardedHeadersFromTrusted initializes r.URL.Scheme (from r.TLS) and r.URL.Host
// (from r.Host) for downstream handlers, and applies X-Forwarded-Proto and X-Forwarded-For
// overrides ONLY when proxyCount > 0 and the original immediate peer (PeerAddr(r)) is
// within trustedProxies. If trustedProxies is empty or proxyCount <= 0, forwarding headers
// are ignored.
//
// Set proxyCount to the maximum number of trusted proxies in front of the service (including the
// immediate peer). For proxyCount >= 2, trailing X-Forwarded-For hops are skipped right-to-left
// only while they remain within trustedProxies, preventing spoofing when fewer proxies are traversed.
// When r.RemoteAddr is updated, the original peer address is preserved in r.Context()
// (via PeerAddrFromContext) so downstream trusted-proxy middlewares such as
// redirect.ForceHTTPSFromTrusted compose safely in any order.
func ForwardedHeadersFromTrusted(
	trustedProxies []netip.Prefix,
	proxyCount int,
) func(http.Handler) http.Handler {
	trusted := normalizePrefixes(trustedProxies)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				// Populate the URL object for later handlers.
				r.URL.Scheme = "http"
				r.URL.Host = r.Host
				if r.TLS != nil {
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

				idx := len(ips) - 1
				for skipped := 0; skipped < proxyCount-1 && idx > 0; skipped++ {
					if !IsTrustedPeer(ips[idx], trusted) {
						break
					}
					idx--
				}
				if addr, ok := netutil.ParseAddr(ips[idx]); ok {
					r = withOriginalPeerAddr(r)
					r.RemoteAddr = addr.String()
				}

				next.ServeHTTP(w, r)
			},
		)
	}
}
