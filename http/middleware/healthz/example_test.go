package healthz_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"
	"github.com/dustedcodes/go-pkg/http/middleware/healthz"
)

func Example() {
	slog.SetDefault(slog.New(slog.DiscardHandler)) // check failures are logged at Warn

	var ready atomic.Bool // e.g. flipped once caches are warm
	handler := chain.Compose(
		healthz.LivenessProbe,
		healthz.Probe("/ready", func(context.Context) error {
			if !ready.Load() {
				return errors.New("warming up")
			}
			return nil
		}),
	)(http.NotFoundHandler())

	get := func(method, path string) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		fmt.Println(method, path, rec.Code, rec.Body.String())
	}
	get(http.MethodGet, "/ping")
	get(http.MethodGet, "/ready")
	ready.Store(true)
	get(http.MethodGet, "/ready")
	get(http.MethodPost, "/ready")

	// Output:
	// GET /ping 200 pong
	// GET /ready 503 Service Unavailable
	// GET /ready 200 ok
	// POST /ready 405 Method Not Allowed
}
