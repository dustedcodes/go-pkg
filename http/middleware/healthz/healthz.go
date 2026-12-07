// Package healthz provides HTTP liveness probe middleware.
package healthz

import (
	"io"
	"net/http"
)

// LivenessProbe responds with 200 OK ("pong") to GET and HEAD requests on /ping.
func LivenessProbe(next http.Handler) http.Handler {
	return http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/ping" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusOK)
				if r.Method == http.MethodGet {
					if _, err := io.WriteString(w, "pong"); err != nil {
						return
					}
				}
				return
			}
			next.ServeHTTP(w, r)
		})
}
