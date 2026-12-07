// Package redirect provides HTTP middleware for HTTPS enforcement, host canonicalization,
// and trailing-slash normalization.
package redirect

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
)

const (
	httpsProto = "https"
	httpProto  = "http"
)

func isHTTPS(r *http.Request) bool {
	return strings.HasPrefix(r.Proto, "HTTP") &&
		(r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), httpsProto))
}

func redirectStatus(method string) int {
	if method == http.MethodGet || method == http.MethodHead {
		return http.StatusMovedPermanently
	}
	return http.StatusPermanentRedirect
}

func safeFullURL(r *http.Request, host, desiredScheme string) string {
	scheme := desiredScheme
	if scheme == "" {
		if isHTTPS(r) {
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
func ForceHTTPS(
	enable bool,
	hosts ...string,
) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if enable && slices.Contains(hosts, r.Host) && !isHTTPS(r) {
					target := safeFullURL(r, r.Host, httpsProto)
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
				// Strip trailing slashes and collapse leading slashes so a path like
				// "//evil.com/" can never become a protocol-relative open redirect.
				trimmed := "/" + strings.Trim(p, "/")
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
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if enable {
					if dest, ok := hosts[r.Host]; ok {
						target := safeFullURL(r, dest, "")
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
