// Package recoverer provides panic-recovery middleware for net/http handlers.
package recoverer

import (
	"errors"
	"log/slog"
	"net/http"
	"runtime/debug"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"
	"github.com/dustedcodes/go-pkg/internal/httprec"
	"github.com/dustedcodes/go-pkg/logging/slogctx"
)

// PanicHandler handles a recovered panic with direct access to the response writer,
// request, recovered value, and captured stack trace. It typically reports the panic
// and writes an error response.
type PanicHandler func(w http.ResponseWriter, r *http.Request, recovered any, stack []byte)

// HandlePanics recovers from panics in downstream handlers and captures debug.Stack().
//
// If fn is nil, the panic value and stack are logged at Error via slogctx (the
// request-scoped logger, or slog.Default()) and HTTP 500 Internal Server Error is written.
// Otherwise fn is called and is responsible for both reporting and the response.
//
// If the handler had already started the response (sent a status or body) before
// panicking, the status can no longer change: fn (or the default logging) still runs,
// but with a writer that discards writes, and the connection is then aborted with
// http.ErrAbortHandler so clients and caches see a failed response rather than a
// corrupted "successful" one.
//
// http.ErrAbortHandler (including errors wrapping it) is always re-panicked unchanged so
// net/http can abort the connection cleanly.
func HandlePanics(fn PanicHandler) chain.Middleware {
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				rec := httprec.New(w)
				defer func() {
					recovered := recover()
					if recovered == nil {
						return
					}
					if err, ok := recovered.(error); ok && errors.Is(err, http.ErrAbortHandler) {
						panic(recovered)
					}
					stack := debug.Stack()
					started := rec.Started()
					var out http.ResponseWriter = rec
					if started {
						out = &discardWriter{header: make(http.Header)}
					}
					if fn != nil {
						fn(out, r, recovered, stack)
					} else {
						slogctx.Error(r.Context(), "panic recovered",
							slog.Any("panic", recovered),
							slog.String("stack", string(stack)),
							slog.Bool("response.started", started))
						http.Error(out, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					}
					if started {
						panic(http.ErrAbortHandler)
					}
				}()
				next.ServeHTTP(rec, r)
			},
		)
	}
}

// discardWriter is handed to the panic handler once the response has started, so its
// error response cannot be appended to the partial one.
type discardWriter struct{ header http.Header }

func (d *discardWriter) Header() http.Header         { return d.header }
func (d *discardWriter) Write(b []byte) (int, error) { return len(b), nil }
func (d *discardWriter) WriteHeader(int)             {}
