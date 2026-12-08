// Package mware provides a helper for composing standard net/http middleware chains.
package mware

import (
	"net/http"
	"slices"
)

// Middleware represents a standard net/http middleware wrapper.
type Middleware = func(http.Handler) http.Handler

// Bind composes middlewares in execution order so the first middleware is the outermost wrapper.
// Nil middleware entries are skipped, and the input slice is cloned so later mutations by the
// caller do not affect the bound chain. If next is nil, http.NotFoundHandler() is used.
func Bind(middlewares ...func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	chain := slices.Clone(middlewares)
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		for _, middleware := range slices.Backward(chain) {
			if middleware != nil {
				next = middleware(next)
			}
		}
		return next
	}
}
