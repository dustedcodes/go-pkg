// Package redirect provides HTTP middleware for HTTPS, canonical host, and trailing-slash redirects.
package redirect

import (
	"errors"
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

// ErrNoAllowedHosts is returned by ForceHTTPSFromTrusted when enabled with no non-empty hosts.
var ErrNoAllowedHosts = errors.New("redirect: ForceHTTPSFromTrusted requires at least one non-empty host when enabled")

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
) string {
	scheme := desiredScheme
	if scheme == "" {
		if proxy.IsHTTPS(r, trustedProxies) {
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

// ForceHTTPSFromTrusted redirects matching HTTP requests to HTTPS for allowlisted hosts
// (case-insensitive), honoring X-Forwarded-Proto ONLY when the immediate peer is within
// trustedProxies.
//
// When enable is false, a pass-through middleware and nil error are returned (even if hosts is empty).
// When enable is true and no non-empty host remains after trimming, ErrNoAllowedHosts is returned
// so misconfigured/empty host lists cannot silently disable HTTPS enforcement.
//
// This middleware composes safely with proxy.ForwardedHeadersFromTrusted in either order
// by delegating peer-trust and HTTPS detection to proxy.IsHTTPS.
func ForceHTTPSFromTrusted(
	enable bool,
	trustedProxies []netip.Prefix,
	hosts ...string,
) (func(http.Handler) http.Handler, error) {
	if !enable {
		return func(next http.Handler) http.Handler { return next }, nil
	}
	trusted := slices.Clone(trustedProxies)
	allowHosts := make(map[string]string, len(hosts))
	for _, h := range hosts {
		if normalized := strings.ToLower(strings.TrimSpace(h)); normalized != "" {
			allowHosts[normalized] = normalized
		}
	}
	if len(allowHosts) == 0 {
		return nil, ErrNoAllowedHosts
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				reqHost := strings.ToLower(strings.TrimSpace(r.Host))
				if canonical, ok := allowHosts[reqHost]; ok && !proxy.IsHTTPS(r, trusted) {
					target := safeFullURL(r, canonical, httpsProto, trusted)
					//nolint:gosec // canonical comes from the allowlisted hosts map.
					http.Redirect(w, r, target, redirectStatus(r.Method))
					return
				}
				next.ServeHTTP(w, r)
			},
		)
	}, nil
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

// HostsFromTrusted redirects requests from configured source hosts to their canonical
// destination hosts (case-insensitive, e.g. "www.example.com" -> "example.com"), honoring
// X-Forwarded-Proto ONLY when the immediate peer is within trustedProxies.
//
// The hosts map is cloned on construction so subsequent caller mutations cannot race.
// This middleware composes safely with proxy.ForwardedHeadersFromTrusted in either order.
func HostsFromTrusted(
	hosts map[string]string,
	enable bool,
	trustedProxies []netip.Prefix,
) func(http.Handler) http.Handler {
	if !enable {
		return func(next http.Handler) http.Handler { return next }
	}
	trusted := slices.Clone(trustedProxies)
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
					target := safeFullURL(r, dest, "", trusted)
					//nolint:gosec // dest comes from the caller-configured canonical host redirect map.
					http.Redirect(w, r, target, redirectStatus(r.Method))
					return
				}
				next.ServeHTTP(w, r)
			},
		)
	}
}
