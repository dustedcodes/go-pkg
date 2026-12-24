// Package chain provides helpers for composing and conditionally applying standard net/http
// middleware chains.
package chain

import (
	"net/http"
	"path"
	"slices"
	"strings"
)

// Middleware represents a standard net/http middleware wrapper.
//
// It is a type alias rather than a defined type so that any plain
// func(http.Handler) http.Handler, including third-party middleware, can be passed to
// Compose and to this repository's middleware constructors without conversion. As an
// alias it cannot carry methods.
type Middleware = func(http.Handler) http.Handler

// Predicate reports whether a middleware should apply to a request.
type Predicate func(*http.Request) bool

// Compose composes middlewares in execution order so the first middleware is the outermost wrapper.
// Nil middleware entries are skipped, and the input slice is cloned so later mutations by the
// caller do not affect the composed chain. If the http.Handler passed to the returned middleware
// is nil, http.NotFoundHandler() is used.
func Compose(middlewares ...Middleware) Middleware {
	mws := slices.Clone(middlewares)
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		for _, middleware := range slices.Backward(mws) {
			if middleware != nil {
				if wrapped := middleware(next); wrapped != nil {
					next = wrapped
				}
			}
		}
		return next
	}
}

// When applies middleware only to requests for which match returns true; all other requests
// pass straight to next.
//
// If middleware is nil, requests pass straight to next. If match is nil, When fails closed
// by applying middleware to every request so a nil predicate never silently disables a
// security control. The wrapped handler is constructed once when the chain is built.
func When(match Predicate, middleware Middleware) Middleware {
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		if middleware == nil {
			return next
		}
		wrapped := middleware(next)
		if wrapped == nil {
			return next
		}
		if match == nil {
			return wrapped
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r == nil || match(r) {
				wrapped.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// ExceptPaths applies middleware to every request except those whose cleaned URL path
// matches one of paths. It is useful for keeping health probes, ACME challenges, or
// public webhook receivers reachable when wrapping a service in firewall.AllowPrefixes or
// another access gate.
//
// Each non-blank entry in paths is trimmed and normalized with path.Clean:
//   - An entry without a trailing slash (e.g. "/healthz") matches that exact cleaned path.
//   - An entry ending with a trailing slash other than "/" (e.g. "/.well-known/") matches
//     that subtree ("/.well-known" and any path starting with "/.well-known/").
//   - "/" itself matches only the exact root path "/", never every path.
//
// Requests with nil URLs or backslashes in r.URL.Path are never exempted (fail closed), and
// path traversal segments ("..") are resolved via path.Clean before matching so paths like
// "/healthz/../admin" or "/.well-known/../secret" cannot bypass middleware. An empty or
// all-blank paths slice applies middleware to every request.
func ExceptPaths(paths []string, middleware Middleware) Middleware {
	exacts := make(map[string]struct{})
	var prefixes []string

	for _, raw := range paths {
		s := strings.TrimSpace(raw)
		if s == "" || strings.Contains(s, `\`) {
			continue
		}
		if !strings.HasPrefix(s, "/") {
			s = "/" + s
		}
		isPrefix := len(s) > 1 && strings.HasSuffix(s, "/")
		cleaned := path.Clean(s)
		if cleaned == "/" {
			// Never treat "/" as a catch-all subtree prefix.
			exacts["/"] = struct{}{}
			continue
		}
		if isPrefix {
			if !slices.Contains(prefixes, cleaned) {
				prefixes = append(prefixes, cleaned)
			}
		} else {
			exacts[cleaned] = struct{}{}
		}
	}

	if len(exacts) == 0 && len(prefixes) == 0 {
		return When(nil, middleware)
	}

	return When(func(r *http.Request) bool {
		if r == nil || r.URL == nil {
			return true
		}
		reqPath := r.URL.Path
		if strings.Contains(reqPath, `\`) {
			return true
		}
		if !strings.HasPrefix(reqPath, "/") {
			reqPath = "/" + reqPath
		}
		clean := path.Clean(reqPath)
		if _, ok := exacts[clean]; ok {
			return false
		}
		for _, pfx := range prefixes {
			if clean == pfx || strings.HasPrefix(clean, pfx+"/") {
				return false
			}
		}
		return true
	}, middleware)
}
