// Package healthz provides HTTP liveness and readiness probe middleware.
package healthz

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"
	"github.com/dustedcodes/go-pkg/logging/slogctx"
)

// LivenessProbe responds with 200 OK ("pong") and Cache-Control: no-store
// to GET and HEAD requests on /ping, and with 405 Method Not Allowed to other methods on /ping.
func LivenessProbe(next http.Handler) http.Handler {
	return probe("/ping", "pong", nil)(next)
}

// Probe handles requests on path with Cache-Control: no-store. Leading/trailing whitespace
// in path is trimmed, an empty path defaults to "/ping", and a missing leading "/" is
// prepended automatically.
//
// GET and HEAD requests run check with the request context, which is cancelled when the
// client (e.g. the kubelet after its probe timeout) disconnects. When check is nil or
// returns nil, Probe responds with 200 OK ("ok"); otherwise it responds with 503 Service
// Unavailable and logs the error at Warn via slogctx, never including it in the response.
// Other methods on path get 405 Method Not Allowed with "Allow: GET, HEAD"; requests for
// other paths pass through to next.
func Probe(path string, check func(context.Context) error) chain.Middleware {
	path = strings.TrimSpace(path)
	if path == "" {
		path = "/ping"
	} else if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return probe(path, "ok", check)
}

func probe(path, okBody string, check func(context.Context) error) chain.Middleware {
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != path {
					next.ServeHTTP(w, r)
					return
				}
				h := w.Header()
				h.Set("Cache-Control", "no-store")
				if r.Method != http.MethodGet && r.Method != http.MethodHead {
					h.Set("Allow", "GET, HEAD")
					http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
					return
				}

				status, body := http.StatusOK, okBody
				if check != nil {
					if err := check(r.Context()); err != nil {
						slogctx.Warn(r.Context(), "health check failed",
							slog.String("url.path", path), slog.Any("error", err))
						status, body = http.StatusServiceUnavailable, http.StatusText(http.StatusServiceUnavailable)
					}
				}
				h.Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(status)
				if r.Method == http.MethodGet {
					if _, err := io.WriteString(w, body); err != nil {
						// The prober went away mid-response; nothing left to send it.
						slogctx.Debug(r.Context(), "health probe response write failed",
							slog.String("url.path", path), slog.Any("error", err))
					}
				}
			})
	}
}
