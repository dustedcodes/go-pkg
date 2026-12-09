// Package healthz provides HTTP liveness and readiness probe middleware.
package healthz

import (
	"context"
	"io"
	"net/http"
	"strings"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"
)

// LivenessProbe responds with 200 OK ("pong") and Cache-Control: no-store
// to GET and HEAD requests on /ping.
func LivenessProbe(next http.Handler) http.Handler {
	return Probe("/ping", nil)(next)
}

// Probe handles GET and HEAD requests on path with Cache-Control: no-store.
// Leading/trailing whitespace in path is trimmed, an empty path defaults to "/ping", and
// a missing leading "/" is prepended automatically.
// When check is nil or returns nil, it responds with 200 OK ("pong" on /ping, "ok" otherwise).
// When check returns a non-nil error, it responds with 503 Service Unavailable.
func Probe(path string, check func(context.Context) error) chain.Middleware {
	path = strings.TrimSpace(path)
	if path == "" {
		path = "/ping"
	} else if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	okBody := "ok"
	if path == "/ping" {
		okBody = "pong"
	}
	return func(next http.Handler) http.Handler {
		if next == nil {
			next = http.NotFoundHandler()
		}
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == path && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
					w.Header().Set("Content-Type", "text/plain; charset=utf-8")
					w.Header().Set("Cache-Control", "no-store")
					if check != nil {
						if err := check(r.Context()); err != nil {
							w.WriteHeader(http.StatusServiceUnavailable)
							if r.Method == http.MethodGet {
								if _, writeErr := io.WriteString(w, http.StatusText(http.StatusServiceUnavailable)); writeErr != nil {
									return
								}
							}
							return
						}
					}
					w.WriteHeader(http.StatusOK)
					if r.Method == http.MethodGet {
						if _, writeErr := io.WriteString(w, okBody); writeErr != nil {
							return
						}
					}
					return
				}
				next.ServeHTTP(w, r)
			})
	}
}
