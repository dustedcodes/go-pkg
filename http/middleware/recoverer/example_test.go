package recoverer_test

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"

	"github.com/dustedcodes/go-pkg/http/middleware/recoverer"
	"github.com/dustedcodes/go-pkg/logging/slogctx"
)

func ExampleHandlePanics() {
	// A custom PanicHandler reports the panic and writes the error response.
	// (Pass nil instead to log at Error via slogctx and write a plain 500.)
	safe := recoverer.HandlePanics(func(w http.ResponseWriter, r *http.Request, v any, stack []byte) {
		slogctx.Error(r.Context(), "panic recovered",
			slog.Any("panic", v), slog.String("stack", string(stack)))
		http.Error(w, "Something went wrong", http.StatusInternalServerError)
	})
	slog.SetDefault(slog.New(slog.DiscardHandler))

	handler := safe(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("nil map write")
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	fmt.Print(rec.Code, " ", rec.Body.String())

	// Output:
	// 500 Something went wrong
}
