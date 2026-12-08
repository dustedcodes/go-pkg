// Package recoverer provides panic-recovery middleware for net/http handlers.
package recoverer

import (
	"errors"
	"net/http"
	"runtime/debug"
)

// RecoverFunc returns an http.HandlerFunc to handle a recovered panic value.
// If RecoverFunc returns nil, HandlePanics falls back to HTTP 500 Internal Server Error.
type RecoverFunc func(recovered any) http.HandlerFunc

// PanicHandler handles a recovered panic with direct access to the response writer,
// request, recovered value, and captured stack trace.
type PanicHandler func(w http.ResponseWriter, r *http.Request, recovered any, stack []byte)

// HandlePanics recovers from panics in downstream handlers and delegates to f.
// If f is nil or returns a nil handler, HTTP 500 Internal Server Error is written.
// http.ErrAbortHandler is always re-panicked so net/http can abort the connection cleanly.
func HandlePanics(f RecoverFunc) func(http.Handler) http.Handler {
	return HandlePanicsWith(func(w http.ResponseWriter, r *http.Request, recovered any, _ []byte) {
		if f != nil {
			if h := f(recovered); h != nil {
				h(w, r)
				return
			}
		}
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
	})
}

// HandlePanicsWith recovers from panics in downstream handlers, captures debug.Stack(),
// and invokes fn directly with the response writer, request, recovered value, and stack.
// If fn is nil, HTTP 500 Internal Server Error is written.
// http.ErrAbortHandler is always re-panicked so net/http can abort the connection cleanly.
func HandlePanicsWith(fn PanicHandler) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				defer func() {
					if recovered := recover(); recovered != nil {
						if err, ok := recovered.(error); ok && errors.Is(err, http.ErrAbortHandler) {
							panic(http.ErrAbortHandler)
						}
						if fn != nil {
							fn(w, r, recovered, debug.Stack())
							return
						}
						http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					}
				}()
				next.ServeHTTP(w, r)
			},
		)
	}
}
