// Package recoverer provides panic-recovery middleware for net/http handlers.
package recoverer

import (
	"errors"
	"net/http"
	"runtime/debug"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"
)

// PanicHandler handles a recovered panic with direct access to the response writer,
// request, recovered value, and captured stack trace.
type PanicHandler func(w http.ResponseWriter, r *http.Request, recovered any, stack []byte)

// HandlePanics recovers from panics in downstream handlers, captures debug.Stack(),
// and invokes fn directly with the response writer, request, recovered value, and stack.
// If fn is nil, HTTP 500 Internal Server Error is written.
// http.ErrAbortHandler is always re-panicked so net/http can abort the connection cleanly.
func HandlePanics(fn PanicHandler) chain.Middleware {
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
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
