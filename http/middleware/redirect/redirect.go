// Package redirect provides HTTP middleware for HTTPS, canonical host, and trailing-slash redirects.
package redirect

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"
	"github.com/dustedcodes/go-pkg/http/middleware/proxy"
	"github.com/dustedcodes/go-pkg/internal/netutil"
)

const (
	httpProto  = "http"
	httpsProto = "https"
)

var (
	// ErrNoAllowedHosts is returned when a redirect middleware has no usable hosts.
	ErrNoAllowedHosts = errors.New("redirect: at least one non-empty host is required")
	// ErrInvalidHost is returned when a configured host or redirect destination is invalid.
	ErrInvalidHost = errors.New("redirect: invalid host")
	// ErrCycle is returned when a host redirect map contains a self-redirect or cycle.
	ErrCycle = errors.New("redirect: host map contains a redirect cycle")
)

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
	rawPath := r.URL.RawPath
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
		if rawPath != "" && !strings.HasPrefix(rawPath, "/") {
			rawPath = "/" + rawPath
		}
	}

	u := url.URL{
		Scheme:   scheme,
		Host:     host,
		Path:     path,
		RawPath:  rawPath,
		RawQuery: r.URL.RawQuery,
	}
	return u.String()
}

// ForceHTTPSFromTrusted redirects matching HTTP requests to HTTPS for allowlisted hosts
// (case-insensitive), honoring X-Forwarded-Proto ONLY when the immediate peer is within
// trustedProxies.
//
// A host listed without a port ("example.com") matches requests on any port
// ("example.com:8080") and redirects to the listed host on the default HTTPS port.
// A host listed with a port ("example.com:8443") only matches requests on that exact port.
//
// ErrNoAllowedHosts is returned if no non-empty host remains after trimming, and
// ErrInvalidHost is returned if any host contains a scheme, path, whitespace, or invalid
// character. To disable the redirect (e.g. in local development), leave the middleware
// out of the chain instead of constructing it.
//
// This middleware composes safely with proxy.ForwardedHeadersFromTrusted in either order
// by delegating peer-trust and HTTPS detection to proxy.IsHTTPS.
func ForceHTTPSFromTrusted(
	trustedProxies []netip.Prefix,
	hosts ...string,
) (chain.Middleware, error) {
	trusted := netutil.NormalizePrefixes(trustedProxies)
	allowHosts := make(map[string]string, len(hosts))
	for _, h := range hosts {
		if normalized := netutil.NormalizeHost(h); normalized != "" {
			if !netutil.IsValidHost(normalized) {
				return nil, ErrInvalidHost
			}
			allowHosts[normalized] = normalized
		}
	}
	if len(allowHosts) == 0 {
		return nil, ErrNoAllowedHosts
	}
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if canonical, ok := netutil.LookupHost(allowHosts, r.Host); ok && !proxy.IsHTTPS(r, trusted) {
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

// TrailingSlash redirects HTTP requests (where r.Proto starts with "HTTP") with a
// trailing slash (other than "/") to a safe relative path without the trailing slash.
func TrailingSlash(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			p := r.URL.Path
			if strings.HasPrefix(r.Proto, "HTTP") && len(p) > 1 && strings.HasSuffix(p, "/") {
				// Strip trailing slashes and normalize backslashes/leading slashes so paths like
				// "//evil.com/" or "/\evil.com/" can never become protocol-relative open redirects.
				cleaned := strings.ReplaceAll(p, "\\", "/")
				trimmed := "/" + strings.Trim(cleaned, "/")
				var rawPath string
				if r.URL.RawPath != "" && !strings.Contains(p, "\\") && !strings.Contains(r.URL.RawPath, "\\") {
					rawPath = "/" + strings.Trim(r.URL.RawPath, "/")
				}
				target := url.URL{
					Path:     trimmed,
					RawPath:  rawPath,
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
// A source host without a port ("www.example.com") matches requests on any port, while a
// source host with a port ("www.example.com:8080") only matches that exact port. Requests
// are redirected to the destination host exactly as configured.
//
// Returns ErrNoAllowedHosts if hosts is empty, ErrInvalidHost if any source or destination
// host is invalid (empty, contains a scheme, path, or whitespace), or ErrCycle if hosts
// contains a self-redirect or multi-hop redirect cycle. To disable the redirect, leave the
// middleware out of the chain instead of constructing it.
//
// The hosts map is cloned on construction so subsequent caller mutations cannot race.
// This middleware composes safely with proxy.ForwardedHeadersFromTrusted in either order.
func HostsFromTrusted(
	trustedProxies []netip.Prefix,
	hosts map[string]string,
) (chain.Middleware, error) {
	if len(hosts) == 0 {
		return nil, ErrNoAllowedHosts
	}
	trusted := netutil.NormalizePrefixes(trustedProxies)
	normalized := make(map[string]string, len(hosts))
	for src, dst := range hosts {
		k := netutil.NormalizeHost(src)
		v := netutil.NormalizeHost(dst)
		if !netutil.IsValidHost(k) || !netutil.IsValidHost(v) {
			return nil, ErrInvalidHost
		}
		if k == v {
			return nil, ErrCycle
		}
		if prev, exists := normalized[k]; exists && prev != v {
			return nil, fmt.Errorf("%w: conflicting redirect for %q", ErrInvalidHost, k)
		}
		normalized[k] = v
	}
	for start := range normalized {
		visited := map[string]struct{}{start: {}}
		curr := normalized[start]
		for {
			// Resolve hops exactly like the request path does so that a port-less source
			// (e.g. "example.com") matching a ported destination ("example.com:8080") is caught.
			nextHost, ok := netutil.LookupHost(normalized, curr)
			if !ok {
				break
			}
			if _, seen := visited[curr]; seen {
				return nil, ErrCycle
			}
			visited[curr] = struct{}{}
			curr = nextHost
		}
	}
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if dest, ok := netutil.LookupHost(normalized, r.Host); ok {
					target := safeFullURL(r, dest, "", trusted)
					//nolint:gosec // dest comes from the validated caller-configured host redirect map.
					http.Redirect(w, r, target, redirectStatus(r.Method))
					return
				}
				next.ServeHTTP(w, r)
			},
		)
	}, nil
}
