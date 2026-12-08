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

func TestHandlePanics_NilReturnedHandlerAndHandlePanicsWith(t *testing.T) {
	// Returning nil from RecoverFunc must fall back to 500 rather than double-panicking.
	var called bool
	h := HandlePanics(func(any) http.HandlerFunc {
		called = true
		return nil
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("kaboom")
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if !called || rec.Code != http.StatusInternalServerError {
		t.Fatalf("called=%v code=%d, want true / 500", called, rec.Code)
	}

	// HandlePanicsWith receives request, recovered value, and non-empty stack trace.
	var gotPath string
	var gotRecovered any
	var gotStackLen int
	h2 := HandlePanicsWith(func(w http.ResponseWriter, r *http.Request, recovered any, stack []byte) {
		gotPath = r.URL.Path
		gotRecovered = recovered
		gotStackLen = len(stack)
		w.WriteHeader(http.StatusInternalServerError)
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("direct-panic")
	}))

	rec2 := httptest.NewRecorder()
	h2.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/boom", nil))
	if rec2.Code != http.StatusInternalServerError || gotPath != "/boom" || gotRecovered != "direct-panic" || gotStackLen == 0 {
		t.Fatalf("HandlePanicsWith got code=%d path=%q rec=%v stackLen=%d", rec2.Code, gotPath, gotRecovered, gotStackLen)
	}
}
