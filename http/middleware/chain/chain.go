// Package chain provides a helper for composing standard net/http middleware chains.
package chain

import (
	"net/http"
	"slices"
)

// Middleware represents a standard net/http middleware wrapper.
type Middleware = func(http.Handler) http.Handler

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
