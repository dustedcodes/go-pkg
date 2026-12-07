package recoverer

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHandlePanics_RecoversNormalPanic(t *testing.T) {
	var recoveredVal any
	h := HandlePanics(func(recovered any) http.HandlerFunc {
		recoveredVal = recovered
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusInternalServerError || recoveredVal != "boom" {
		t.Fatalf("code=%d recovered=%v", rec.Code, recoveredVal)
	}
}

func TestHandlePanics_RePanicsErrAbortHandler(t *testing.T) {
	h := HandlePanics(func(any) http.HandlerFunc {
		t.Fatal("recover func should not be called for http.ErrAbortHandler")
		return nil
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))

	defer func() {
		r := recover()
		err, ok := r.(error)
		if !ok || !errors.Is(err, http.ErrAbortHandler) {
			t.Fatalf("expected http.ErrAbortHandler to be re-panicked, got %v", r)
		}
	}()

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
}
