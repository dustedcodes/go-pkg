// Package mware provides a helper for composing standard net/http middleware chains.
package mware

import (
	"net/http"
	"slices"
)

// Bind composes middlewares in execution order so the first middleware is the outermost wrapper.
// Nil middleware entries are skipped.
func Bind(middlewares ...func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		for _, middleware := range slices.Backward(middlewares) {
			if middleware != nil {
				next = middleware(next)
			}
		}
		return next
	}
}
