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

var (
	// ErrNoAllowedHosts is returned when an enabled redirect middleware has no usable hosts.
	ErrNoAllowedHosts = errors.New("redirect: at least one non-empty host is required when enabled")
	// ErrInvalidHost is returned when a configured host or redirect destination is invalid.
	ErrInvalidHost = errors.New("redirect: invalid host")
	// ErrCycle is returned when a host redirect map contains a self-redirect or cycle.
	ErrCycle = errors.New("redirect: host map contains a redirect cycle")
)

func isValidHost(host string) bool {
	if host == "" {
		return false
	}
	if strings.Contains(host, "://") || strings.ContainsAny(host, `/\?#@`) {
		return false
	}
	for i := range len(host) {
		if host[i] <= 0x20 || host[i] == 0x7f {
			return false
		}
	}
	return true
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
// When enable is false, a pass-through middleware and nil error are returned (even if hosts is empty).
// When enable is true, ErrNoAllowedHosts is returned if no non-empty host remains after trimming,
// and ErrInvalidHost is returned if any host contains a scheme, path, whitespace, or invalid character.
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
			if !isValidHost(normalized) {
				return nil, ErrInvalidHost
			}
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
// When enable is false, a pass-through middleware and nil error are returned.
// When enable is true, returns ErrNoAllowedHosts if hosts is empty, ErrInvalidHost if any source
// or destination host is invalid (empty, contains a scheme, path, or whitespace), or ErrCycle if
// hosts contains a self-redirect or multi-hop redirect cycle.
//
// The hosts map is cloned on construction so subsequent caller mutations cannot race.
// This middleware composes safely with proxy.ForwardedHeadersFromTrusted in either order.
func HostsFromTrusted(
	enable bool,
	trustedProxies []netip.Prefix,
	hosts map[string]string,
) (func(http.Handler) http.Handler, error) {
	if !enable {
		return func(next http.Handler) http.Handler { return next }, nil
	}
	if len(hosts) == 0 {
		return nil, ErrNoAllowedHosts
	}
	trusted := slices.Clone(trustedProxies)
	normalized := make(map[string]string, len(hosts))
	for src, dst := range hosts {
		k := strings.ToLower(strings.TrimSpace(src))
		v := strings.TrimSpace(dst)
		if !isValidHost(k) || !isValidHost(v) {
			return nil, ErrInvalidHost
		}
		if strings.EqualFold(k, v) {
			return nil, ErrCycle
		}
		normalized[k] = v
	}
	for start := range normalized {
		visited := map[string]struct{}{start: {}}
		curr := strings.ToLower(normalized[start])
		for {
			nextHost, ok := normalized[curr]
			if !ok {
				break
			}
			if _, seen := visited[curr]; seen {
				return nil, ErrCycle
			}
			visited[curr] = struct{}{}
			curr = strings.ToLower(nextHost)
		}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				reqHost := strings.ToLower(strings.TrimSpace(r.Host))
				if dest, ok := normalized[reqHost]; ok {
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
