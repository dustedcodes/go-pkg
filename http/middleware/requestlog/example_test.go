package requestlog_test

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"

	"github.com/dustedcodes/go-pkg/http/middleware/requestlog"
	"github.com/dustedcodes/go-pkg/logging/handler/logfmt"
	"github.com/dustedcodes/go-pkg/logging/slogctx"
)

func ExampleMiddleware() {
	handler := logfmt.NewHandler(logfmt.Options{
		Writer: os.Stdout,
		// Keep only a few attributes so this example's output is stable.
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			switch a.Key {
			case slog.LevelKey, slog.MessageKey, "request.id", "url.path", "http.response.status_code":
				return a
			}
			return slog.Attr{}
		},
	})

	mw := requestlog.Middleware(requestlog.Options{
		BaseHandler: handler,
		// Only the ingress may set X-Request-ID; anyone else gets a generated ID.
		TrustedProxies:       []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		WriteRequestIDHeader: true,
	})
	app := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		slogctx.Info(r.Context(), "Loading orders")
		w.WriteHeader(http.StatusNoContent)
	}))

	req := httptest.NewRequest(http.MethodGet, "/orders", nil) // from 192.0.2.1
	req.Header.Set("X-Request-ID", "ingress-42")
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	fmt.Println("X-Request-ID:", rec.Header().Get("X-Request-ID"))
	// Output:
	// level=INFO msg="Loading orders" request.id=ingress-42
	// level=INFO msg="HTTP request completed" request.id=ingress-42 url.path=/orders http.response.status_code=204
	// X-Request-ID: ingress-42
}
