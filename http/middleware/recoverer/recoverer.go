// Package recoverer provides panic-recovery middleware for net/http handlers.
package recoverer

import (
	"errors"
	"net/http"
)

// RecoverFunc returns an http.HandlerFunc to handle a recovered panic value.
type RecoverFunc func(recovered any) http.HandlerFunc

// HandlePanics recovers from panics in downstream handlers and delegates to f.
// http.ErrAbortHandler is always re-panicked so net/http can abort the connection cleanly.
func HandlePanics(f RecoverFunc) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				defer func() {
					if recovered := recover(); recovered != nil {
						if err, ok := recovered.(error); ok && errors.Is(err, http.ErrAbortHandler) {
							panic(http.ErrAbortHandler)
						}
						if f != nil {
							f(recovered)(w, r)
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
