package chain_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/dustedcodes/go-pkg/http/middleware/chain"
)

func ExampleCompose() {
	logStep := func(name string) chain.Middleware {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Println(name, "before")
				next.ServeHTTP(w, r)
				fmt.Println(name, "after")
			})
		}
	}

	var maybeAuth chain.Middleware // nil, e.g. disabled in development: skipped by Compose

	handler := chain.Compose(
		logStep("outer"), // listed first, so runs first
		maybeAuth,
		logStep("inner"),
	)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		fmt.Println("handler")
	}))

	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	// Output:
	// outer before
	// inner before
	// handler
	// inner after
	// outer after
}

func ExampleExceptPaths() {
	denyAll := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		})
	}
	app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	handler := chain.ExceptPaths([]string{"/healthz", "/.well-known/"}, denyAll)(app)

	for _, target := range []string{"/healthz", "/.well-known/acme", "/v1/inboxes"} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		fmt.Println(target, rec.Code)
	}
	// Output:
	// /healthz 200
	// /.well-known/acme 200
	// /v1/inboxes 403
}
