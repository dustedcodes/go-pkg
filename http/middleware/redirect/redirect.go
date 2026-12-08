// Package redirect provides HTTP middleware for HTTPS, canonical host, and trailing-slash redirects.
//
// Security note: Prefer ForceHTTPSFromTrusted and HostsFromTrusted with an explicit
// list of trusted proxy CIDRs so that untrusted clients cannot spoof X-Forwarded-Proto.
package redirect

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/dustedcodes/go-pkg/http/middleware/proxy"
)

const (
	httpProto  = "http"
	httpsProto = "https"
)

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

func isHTTPS(r *http.Request, trustedProxies []netip.Prefix, enforceTrusted bool) bool {
	if !strings.HasPrefix(r.Proto, "HTTP") {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if enforceTrusted {
		peerAddr := r.RemoteAddr
		if orig, ok := proxy.PeerAddrFromContext(r.Context()); ok {
			peerAddr = orig
		}
		if !isTrustedPeer(peerAddr, trustedProxies) {
			return false
		}
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), httpsProto)
}

func redirectStatus(method string) int {
	if method == http.MethodGet || method == http.MethodHead {
		return http.StatusMovedPermanently
	}
	return http.StatusPermanentRedirect
}

func safeFullURL(
	r *http.Request,
	host, desiredScheme string,
	trustedProxies []netip.Prefix,
	enforceTrusted bool,
) string {
	scheme := desiredScheme
	if scheme == "" {
		if isHTTPS(r, trustedProxies, enforceTrusted) {
			scheme = httpsProto
		} else {
			scheme = httpProto
		}
	}

	path := r.URL.Path
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}

	u := url.URL{
		Scheme:   scheme,
		Host:     host,
		Path:     path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}
	return u.String()
}

// ForceHTTPS redirects matching HTTP requests to HTTPS for allowlisted hosts
// (case-insensitive). At least one host must be provided; passing no hosts disables redirection.
//
// Deprecated: Use ForceHTTPSFromTrusted with an explicit list of trusted proxy CIDRs
// so spoofed X-Forwarded-Proto headers cannot bypass HTTPS enforcement.
func ForceHTTPS(
	enable bool,
	hosts ...string,
) func(http.Handler) http.Handler {
	return forceHTTPS(enable, nil, false, hosts...)
}

// ForceHTTPSFromTrusted redirects matching HTTP requests to HTTPS for allowlisted hosts
// (case-insensitive), honoring X-Forwarded-Proto ONLY when the immediate peer is within
// trustedProxies. At least one host must be provided; passing no hosts disables redirection.
//
// This middleware composes safely with proxy.ForwardedHeadersFromTrusted in either order
// by inspecting proxy.PeerAddrFromContext(r.Context()) when available.
func ForceHTTPSFromTrusted(
	enable bool,
	trustedProxies []netip.Prefix,
	hosts ...string,
) func(http.Handler) http.Handler {
	return forceHTTPS(enable, slices.Clone(trustedProxies), true, hosts...)
}

func forceHTTPS(
	enable bool,
	trustedProxies []netip.Prefix,
	enforceTrusted bool,
	hosts ...string,
) func(http.Handler) http.Handler {
	if !enable {
		return func(next http.Handler) http.Handler { return next }
	}
	allowHosts := make(map[string]string, len(hosts))
	for _, h := range hosts {
		if normalized := strings.ToLower(strings.TrimSpace(h)); normalized != "" {
			allowHosts[normalized] = normalized
		}
	}
	if len(allowHosts) == 0 {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				reqHost := strings.ToLower(strings.TrimSpace(r.Host))
				if canonical, ok := allowHosts[reqHost]; ok && !isHTTPS(r, trustedProxies, enforceTrusted) {
					target := safeFullURL(r, canonical, httpsProto, trustedProxies, enforceTrusted)
					//nolint:gosec // canonical comes from the allowlisted hosts map.
					http.Redirect(w, r, target, redirectStatus(r.Method))
					return
				}
				next.ServeHTTP(w, r)
			},
		)
	}
}

// TrailingSlash redirects requests with a trailing slash (other than "/")
// to a safe relative path without the trailing slash.
func TrailingSlash(next http.Handler) http.Handler {
	return http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			p := r.URL.Path
			if strings.HasPrefix(r.Proto, "HTTP") && len(p) > 1 && strings.HasSuffix(p, "/") {
				// Strip trailing slashes and normalize backslashes/leading slashes so paths like
				// "//evil.com/" or "/\evil.com/" can never become protocol-relative open redirects.
				cleaned := strings.ReplaceAll(p, "\\", "/")
				trimmed := "/" + strings.Trim(cleaned, "/")
				target := url.URL{
					Path:     trimmed,
					RawQuery: r.URL.RawQuery,
				}
				http.Redirect(w, r, target.String(), redirectStatus(r.Method))
				return
			}

			next.ServeHTTP(w, r)
		},
	)
}

// Hosts redirects requests from configured source hosts to their canonical destination hosts
// (case-insensitive, e.g. "www.example.com" -> "example.com").
//
// Deprecated: Use HostsFromTrusted with an explicit list of trusted proxy CIDRs
// so untrusted clients cannot spoof X-Forwarded-Proto.
func Hosts(
	hosts map[string]string,
	enable bool,
) func(http.Handler) http.Handler {
	return redirectHosts(hosts, enable, nil, false)
}

// HostsFromTrusted behaves like Hosts (case-insensitive source host matching), honoring
// X-Forwarded-Proto ONLY when the immediate peer is within trustedProxies.
//
// The hosts map is cloned on construction so subsequent caller mutations cannot race.
// This middleware composes safely with proxy.ForwardedHeadersFromTrusted in either order.
func HostsFromTrusted(
	hosts map[string]string,
	enable bool,
	trustedProxies []netip.Prefix,
) func(http.Handler) http.Handler {
	return redirectHosts(hosts, enable, slices.Clone(trustedProxies), true)
}

func redirectHosts(
	hosts map[string]string,
	enable bool,
	trustedProxies []netip.Prefix,
	enforceTrusted bool,
) func(http.Handler) http.Handler {
	if !enable {
		return func(next http.Handler) http.Handler { return next }
	}
	normalized := make(map[string]string, len(hosts))
	for src, dst := range hosts {
		k := strings.ToLower(strings.TrimSpace(src))
		v := strings.TrimSpace(dst)
		if k == "" || v == "" || strings.EqualFold(k, v) {
			continue
		}
		normalized[k] = v
	}
	if len(normalized) == 0 {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				reqHost := strings.ToLower(strings.TrimSpace(r.Host))
				if dest, ok := normalized[reqHost]; ok {
					target := safeFullURL(r, dest, "", trustedProxies, enforceTrusted)
					//nolint:gosec // dest comes from the caller-configured canonical host redirect map.
					http.Redirect(w, r, target, redirectStatus(r.Method))
					return
				}
				next.ServeHTTP(w, r)
			},
		)
	}
}
