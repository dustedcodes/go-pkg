// Package proxy provides HTTP middleware and helpers for stripping untrusted forwarding
// headers, extracting client IP, verifying trusted reverse proxies, and detecting HTTPS
// behind trusted proxies.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"slices"
	"strings"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"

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
// trust even when proxy middleware runs earlier in the chain. The boolean is false when
// no proxy middleware has rewritten the request.
func PeerAddrFromContext(ctx context.Context) (netip.AddrPort, bool) {
	if ctx == nil {
		return netip.AddrPort{}, false
	}
	addr, ok := ctx.Value(peerAddrContextKey{}).(netip.AddrPort)
	return addr, ok && addr.Addr().IsValid()
}

// PeerAddr returns the original immediate peer address of r, preferring the value
// preserved in r.Context() before proxy middleware rewrote r.RemoteAddr. The port is 0
// when r.RemoteAddr carries none. It returns the zero netip.AddrPort (whose Addr is not
// valid) when r is nil or its RemoteAddr is not an IP address (e.g. a Unix socket).
func PeerAddr(r *http.Request) netip.AddrPort {
	if r == nil {
		return netip.AddrPort{}
	}
	if orig, ok := PeerAddrFromContext(r.Context()); ok {
		return orig
	}
	return parseAddrPort(r.RemoteAddr)
}

// parseAddrPort parses "ip:port", "[ipv6]:port", or a bare IP (port 0), unmapping
// IPv4-in-IPv6 addresses. It returns the zero value for anything else.
func parseAddrPort(raw string) netip.AddrPort {
	raw = strings.TrimSpace(raw)
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	if addr, ok := netutil.ParseAddr(raw); ok {
		return netip.AddrPortFrom(addr, 0)
	}
	return netip.AddrPort{}
}

func withOriginalPeerAddr(r *http.Request) *http.Request {
	if _, ok := PeerAddrFromContext(r.Context()); ok {
		return r
	}
	addr := parseAddrPort(r.RemoteAddr)
	if !addr.Addr().IsValid() {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), peerAddrContextKey{}, addr))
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

// isTrustedPeer reports whether remoteAddr (a bare IP, bracketed IPv6, or host:port)
// falls within any prefix in trustedProxies. It fails closed when trustedProxies is empty
// or remoteAddr is not an IP address.
func isTrustedPeer(remoteAddr string, trustedProxies []netip.Prefix) bool {
	if len(trustedProxies) == 0 {
		return false
	}
	addr, ok := netutil.ParseAddr(remoteAddr)
	if !ok {
		return false
	}
	return isTrustedAddr(addr, trustedProxies)
}

// isTrustedAddr reports whether addr falls within any prefix in trustedProxies,
// failing closed for an invalid addr or empty trustedProxies. Prefixes are normalized on
// every call so the exported helpers accept un-normalized input; this costs ~4ns per
// prefix without allocating, so the middlewares' pre-normalized lists share this path.
func isTrustedAddr(addr netip.Addr, trustedProxies []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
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
	return isTrustedAddr(PeerAddr(r).Addr(), trustedProxies)
}

// headerTokens combines all values of a comma-separated list header (such as
// X-Forwarded-For or X-Forwarded-Proto) into trimmed, non-empty tokens in order, so that
// multiple header lines are treated as one list and cannot be used to spoof entries.
func headerTokens(values []string) []string {
	var tokens []string
	for _, headerVal := range values {
		for part := range strings.SplitSeq(headerVal, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				tokens = append(tokens, trimmed)
			}
		}
	}
	return tokens
}

// lastHeaderToken returns the last non-empty token across values, or "" if there is none.
func lastHeaderToken(values []string) string {
	if tokens := headerTokens(values); len(tokens) > 0 {
		return tokens[len(tokens)-1]
	}
	return ""
}

// IsHTTPS reports whether r arrived over HTTPS: either directly via TLS or, when the
// original immediate peer is within trustedProxies, via the trusted RFC 7239 Forwarded
// proto parameter or else the last X-Forwarded-Proto token. It fails closed when r is nil
// or trustedProxies is empty.
//
// If your reverse proxy does not overwrite or remove RFC 7239 Forwarded or
// X-Forwarded-Proto, mount StripHeaders for those headers ahead of any middleware or
// handler that calls IsHTTPS so clients cannot spoof the protocol through them.
func IsHTTPS(r *http.Request, trustedProxies []netip.Prefix) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if !IsTrustedRequest(r, trustedProxies) {
		return false
	}
	if trusted := trustedForwardedSuffix(parseAllForwarded(r.Header.Values("Forwarded")), trustedProxies, -1); len(trusted) > 0 {
		if _, _, proto := forwardedValues(trusted); proto != "" {
			return strings.EqualFold(proto, https)
		}
	}
	return strings.EqualFold(lastHeaderToken(r.Header.Values("X-Forwarded-Proto")), https)
}

// clientIPFromXFF extracts the client IP from one or more X-Forwarded-For style header
// values by walking right-to-left and skipping entries that fall within trustedProxies.
// Entries may be bare IPs, host:port, or bracketed IPv6. If all entries are within
// trustedProxies, the leftmost entry is used. It returns the zero netip.Addr (IsValid
// false) when there are no entries or the selected entry is not a valid IP address.
func clientIPFromXFF(xffValues []string, trustedProxies []netip.Prefix) netip.Addr {
	ips := headerTokens(xffValues)
	if len(ips) == 0 {
		return netip.Addr{}
	}
	selected := ips[0]
	for _, ip := range slices.Backward(ips) {
		if !isTrustedPeer(ip, trustedProxies) {
			selected = ip
			break
		}
	}
	addr, _ := netutil.ParseAddr(selected)
	return addr
}

// StripHeaders returns middleware that removes the named request headers (matched
// case-insensitively via canonical MIME header keys) from every incoming request before
// invoking next. Names are not validated, so custom header names work as well. Empty or
// whitespace-only names are ignored, and when no names remain (including StripHeaders()
// with no arguments) the middleware strips nothing and passes every request through.
//
// Mount StripHeaders ahead of ForwardedHeadersFromTrusted, RealIPFromTrusted,
// redirect.ForceHTTPSFromTrusted, redirect.HostsFromTrusted, and requestlog.Middleware to
// drop every forwarding header that your reverse proxies do not overwrite or remove
// themselves. Proxies differ: many set X-Forwarded-For and X-Forwarded-Proto but pass
// client-supplied RFC 7239 Forwarded and X-Forwarded-Host through untouched, while others
// set no forwarding headers at all unless configured to. Check your proxy's documentation
// and strip each forwarding header it does not overwrite, for example
// StripHeaders("Forwarded", "X-Forwarded-Host"), so clients cannot spoof their IP, host,
// or scheme through it.
//
// When a request carries none of the configured headers, it is passed on unchanged without
// allocating. Otherwise, the request is shallow-copied and its Header map cloned before
// deletion, so the caller's request is never mutated.
func StripHeaders(headers ...string) chain.Middleware {
	var toStrip []string
	for _, h := range headers {
		trimmed := strings.TrimSpace(h)
		if trimmed == "" {
			continue
		}
		if canonical := textproto.CanonicalMIMEHeaderKey(trimmed); !slices.Contains(toStrip, canonical) {
			toStrip = append(toStrip, canonical)
		}
	}

	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		if len(toStrip) == 0 {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			present := slices.ContainsFunc(toStrip, func(name string) bool {
				_, ok := r.Header[name]
				return ok
			})
			if present {
				rCopy := *r
				rCopy.Header = r.Header.Clone()
				for _, name := range toStrip {
					delete(rCopy.Header, name)
				}
				r = &rCopy
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RealIPFromTrusted inspects headersToCheck in order and sets r.RemoteAddr to the
// resolved client IP ONLY when the original immediate peer (PeerAddr(r)) is within
// trustedProxies. If trustedProxies is empty, forwarding headers are never trusted.
//
// When r.RemoteAddr is updated, the original peer address is preserved in r.Context()
// (via PeerAddrFromContext) so downstream trusted-proxy middlewares compose safely in any order.
// All values for each header are combined and walked right-to-left, skipping entries
// within trustedProxies, so both single-value headers (e.g., "X-Real-IP",
// "CF-Connecting-IP") and multi-value headers (e.g., "X-Forwarded-For") resist leftmost
// client IP spoofing. Once a configured header contains a non-empty value, lower-priority
// headers are not consulted even if that value is malformed.
func RealIPFromTrusted(
	trustedProxies []netip.Prefix,
	headersToCheck ...string,
) chain.Middleware {
	trusted := netutil.NormalizePrefixes(trustedProxies)
	headers := slices.Clone(headersToCheck)
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if !IsTrustedRequest(r, trusted) {
					next.ServeHTTP(w, r)
					return
				}
				for _, headerName := range headers {
					vals := r.Header.Values(headerName)
					if lastHeaderToken(vals) == "" {
						continue
					}
					if addr := clientIPFromXFF(vals, trusted); addr.IsValid() {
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
// (from r.Host) for downstream handlers, and applies RFC 7239 Forwarded and legacy
// X-Forwarded-Proto / X-Forwarded-Host / X-Forwarded-For overrides ONLY when the original
// immediate peer (PeerAddr(r)) is within trustedProxies. If trustedProxies is empty,
// forwarding headers are ignored.
//
// RFC 7239 Forwarded takes precedence over legacy X-Forwarded-* headers per parameter
// (proto, host, for), and only elements appended by trusted proxies (bounded by proxyCount)
// are consulted so client-injected leftmost hops cannot spoof client IP, host, or scheme.
// r.Host is intentionally left unchanged so downstream host allowlists and redirects continue
// matching the request Host header; the resolved forwarded host is placed in r.URL.Host.
//
// Set proxyCount to the maximum number of trusted proxies in front of the service (including the
// immediate peer); values below 1 are treated as 1. For proxyCount >= 2, trailing hops are skipped right-to-left only while they
// remain within trustedProxies, preventing spoofing when fewer proxies are traversed.
// When r.RemoteAddr is updated, the original peer address is preserved in r.Context()
// (via PeerAddrFromContext) so downstream middlewares (such as redirect.ForceHTTPSFromTrusted
// and requestlog.Middleware) see both the resolved client address and the original TCP peer.
//
// X-Forwarded-Proto and X-Forwarded-Host are read from their last token regardless of
// proxyCount, so with several proxies that append to (rather than overwrite) them the
// innermost proxy wins; prefer the RFC 7239 Forwarded header in multi-proxy setups.
//
// If your proxies do not overwrite or remove every forwarding header read here (Forwarded,
// X-Forwarded-For, X-Forwarded-Proto, X-Forwarded-Host), mount StripHeaders for the ones
// they pass through, for example StripHeaders("Forwarded", "X-Forwarded-Host"), earlier in
// the middleware chain so client-supplied values cannot pass through a trusted proxy.
func ForwardedHeadersFromTrusted(
	trustedProxies []netip.Prefix,
	proxyCount int,
) chain.Middleware {
	trusted := netutil.NormalizePrefixes(trustedProxies)
	proxyCount = max(proxyCount, 1)
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				// Clone request URL so we populate Scheme/Host without mutating caller state.
				rCopy := *r
				var u url.URL
				if r.URL != nil {
					u = *r.URL
				}
				u.Scheme = "http"
				u.Host = r.Host
				if r.TLS != nil {
					u.Scheme = https
				}
				rCopy.URL = &u
				r = &rCopy

				// Skip if no trusted proxies are configured or peer is untrusted.
				if !IsTrustedRequest(r, trusted) {
					next.ServeHTTP(w, r)
					return
				}

				// Parse RFC 7239 Forwarded header, keeping only the trusted proxy suffix.
				trustedFwd := trustedForwardedSuffix(
					parseAllForwarded(r.Header.Values("Forwarded")),
					trusted,
					proxyCount,
				)
				fwdFor, fwdHost, fwdProto := forwardedValues(trustedFwd)

				// Scheme priority: Forwarded proto > X-Forwarded-Proto > r.TLS > http.
				proto := fwdProto
				if proto == "" {
					proto = lastHeaderToken(r.Header.Values("X-Forwarded-Proto"))
				}
				if strings.EqualFold(proto, https) {
					r.URL.Scheme = https
				} else if strings.EqualFold(proto, "http") {
					r.URL.Scheme = "http"
				}

				// Host priority: Forwarded host > X-Forwarded-Host > r.Host.
				host := fwdHost
				if host == "" {
					host = lastHeaderToken(r.Header.Values("X-Forwarded-Host"))
				}
				if netutil.IsValidHost(host) {
					r.URL.Host = host
				}

				// Client IP priority: Forwarded for > X-Forwarded-For (bounded by proxyCount).
				if fwdFor != "" {
					if addr, ok := netutil.ParseAddr(fwdFor); ok {
						r = withOriginalPeerAddr(r)
						r.RemoteAddr = addr.String()
					}
					next.ServeHTTP(w, r)
					return
				}

				// Combine all X-Forwarded-For header values to prevent multi-header spoofing.
				ips := headerTokens(r.Header.Values("X-Forwarded-For"))
				if len(ips) == 0 {
					next.ServeHTTP(w, r)
					return
				}

				idx := len(ips) - 1
				for skipped := 0; skipped < proxyCount-1 && idx > 0; skipped++ {
					if !isTrustedPeer(ips[idx], trusted) {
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
