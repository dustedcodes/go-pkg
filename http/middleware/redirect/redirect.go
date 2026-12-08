// Package redirect provides HTTP middleware for HTTPS enforcement, host canonicalization,
// and trailing-slash normalization.
package redirect

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

const (
	httpsProto = "https"
	httpProto  = "http"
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
	if enforceTrusted && !isTrustedPeer(r.RemoteAddr, trustedProxies) {
		return false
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

// ForceHTTPS redirects matching HTTP requests to HTTPS for allowlisted hosts.
// Prefer ForceHTTPSFromTrusted when untrusted clients can reach the service directly
// so that spoofed X-Forwarded-Proto headers cannot bypass HTTPS enforcement.
func ForceHTTPS(
	enable bool,
	hosts ...string,
) func(http.Handler) http.Handler {
	return forceHTTPS(enable, nil, false, hosts...)
}

// ForceHTTPSFromTrusted redirects matching HTTP requests to HTTPS for allowlisted hosts,
// honoring X-Forwarded-Proto ONLY when the immediate peer (r.RemoteAddr) is within trustedProxies.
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
	allowHosts := slices.Clone(hosts)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if enable && slices.Contains(allowHosts, r.Host) && !isHTTPS(r, trustedProxies, enforceTrusted) {
					target := safeFullURL(r, r.Host, httpsProto, trustedProxies, enforceTrusted)
					//nolint:gosec // r.Host is explicitly validated against the allowlisted hosts slice.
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
// (e.g. "www.example.com" -> "example.com").
func Hosts(
	hosts map[string]string,
	enable bool,
) func(http.Handler) http.Handler {
	return redirectHosts(hosts, enable, nil, false)
}

// HostsFromTrusted behaves like Hosts, honoring X-Forwarded-Proto ONLY when the immediate
// peer (r.RemoteAddr) is within trustedProxies.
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
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if enable {
					if dest, ok := hosts[r.Host]; ok {
						target := safeFullURL(r, dest, "", trustedProxies, enforceTrusted)
						//nolint:gosec // dest comes from the caller-configured canonical host redirect map.
						http.Redirect(w, r, target, redirectStatus(r.Method))
						return
					}
				}
				next.ServeHTTP(w, r)
			},
		)
	}
}
