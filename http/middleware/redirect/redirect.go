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
	// ErrNoHosts is returned when a redirect middleware has no usable hosts.
	ErrNoHosts = errors.New("redirect: at least one non-empty host is required")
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

// absoluteURL builds the redirect target for r on scheme://host from validated parts
// only (never r.Host or r.RequestURI), keeping r's path and query.
func absoluteURL(r *http.Request, scheme, host string) string {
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
// ErrNoHosts is returned if no non-empty host remains after trimming, and an error wrapping
// ErrInvalidHost (naming the entry's index) is returned if any host contains a scheme, path,
// whitespace, or invalid character. To disable the redirect (e.g. in local development), leave the middleware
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
	for i, h := range hosts {
		if normalized := netutil.NormalizeHost(h); normalized != "" {
			if !netutil.IsValidHost(normalized) {
				return nil, fmt.Errorf("%w at index %d", ErrInvalidHost, i)
			}
			allowHosts[normalized] = normalized
		}
	}
	if len(allowHosts) == 0 {
		return nil, ErrNoHosts
	}
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if canonical, ok := netutil.MatchHost(allowHosts, r.Host); ok && !proxy.IsHTTPS(r, trusted) {
					target := absoluteURL(r, httpsProto, canonical)
					//nolint:gosec // canonical comes from the allowlisted hosts map.
					http.Redirect(w, r, target, redirectStatus(r.Method))
					return
				}
				next.ServeHTTP(w, r)
			},
		)
	}, nil
}

// TrailingSlash redirects requests whose path has a trailing slash (other than "/") to a
// safe relative path without it, keeping the query.
func TrailingSlash(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	return http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			p := r.URL.Path
			if len(p) > 1 && strings.HasSuffix(p, "/") {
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
// are redirected to the destination host exactly as configured. Chains are resolved on
// construction, so {"a": "b", "b": "c"} sends requests for "a" straight to "c".
//
// Returns ErrNoHosts if hosts is empty, or an error naming the source host that wraps
// ErrInvalidHost if a source or destination host is invalid (empty, contains a scheme,
// path, or whitespace) or two sources normalize to the same host with different
// destinations, or ErrCycle if hosts contains a self-redirect or multi-hop redirect cycle. To disable the redirect, leave the
// middleware out of the chain instead of constructing it.
//
// The hosts map is cloned on construction so subsequent caller mutations cannot race.
// This middleware composes safely with proxy.ForwardedHeadersFromTrusted in either order.
func HostsFromTrusted(
	trustedProxies []netip.Prefix,
	hosts map[string]string,
) (chain.Middleware, error) {
	if len(hosts) == 0 {
		return nil, ErrNoHosts
	}
	trusted := netutil.NormalizePrefixes(trustedProxies)
	normalized := make(map[string]string, len(hosts))
	for src, dst := range hosts {
		k := netutil.NormalizeHost(src)
		v := netutil.NormalizeHost(dst)
		if !netutil.IsValidHost(k) || !netutil.IsValidHost(v) {
			return nil, fmt.Errorf("%w: redirect from %q", ErrInvalidHost, src)
		}
		if k == v {
			return nil, fmt.Errorf("%w: %q redirects to itself", ErrCycle, src)
		}
		if prev, exists := normalized[k]; exists && prev != v {
			return nil, fmt.Errorf("%w: conflicting redirects from %q", ErrInvalidHost, k)
		}
		normalized[k] = v
	}
	final := make(map[string]string, len(normalized))
	for src := range normalized {
		dst, err := resolveChain(normalized, src)
		if err != nil {
			return nil, err
		}
		final[src] = dst
	}
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if dest, ok := netutil.MatchHost(final, r.Host); ok {
					scheme := httpProto
					if proxy.IsHTTPS(r, trusted) {
						scheme = httpsProto
					}
					target := absoluteURL(r, scheme, dest)
					//nolint:gosec // dest comes from the validated caller-configured host redirect map.
					http.Redirect(w, r, target, redirectStatus(r.Method))
					return
				}
				next.ServeHTTP(w, r)
			},
		)
	}, nil
}

// resolveChain follows the redirects from src through m until a destination no source
// matches, returning that final destination or ErrCycle. Hops are resolved with
// netutil.MatchHost exactly like requests are, so a port-less source ("example.com")
// matching a ported destination ("example.com:8080") counts as a hop.
func resolveChain(m map[string]string, src string) (string, error) {
	visited := map[string]struct{}{src: {}}
	curr := m[src]
	for {
		next, ok := netutil.MatchHost(m, curr)
		if !ok {
			return curr, nil
		}
		if _, seen := visited[curr]; seen {
			return "", fmt.Errorf("%w: starting from %q", ErrCycle, src)
		}
		visited[curr] = struct{}{}
		curr = next
	}
}
