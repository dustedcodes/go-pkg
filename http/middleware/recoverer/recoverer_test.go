package recoverer

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHandlePanics_RecoversNormalPanic(t *testing.T) {
	var gotPath string
	var gotRecovered any
	var gotStackLen int
	h := HandlePanics(func(w http.ResponseWriter, r *http.Request, recovered any, stack []byte) {
		gotPath = r.URL.Path
		gotRecovered = recovered
		gotStackLen = len(stack)
		w.WriteHeader(http.StatusInternalServerError)
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/boom", nil))
	if rec.Code != http.StatusInternalServerError || gotPath != "/boom" || gotRecovered != "boom" || gotStackLen == 0 {
		t.Fatalf("code=%d path=%q recovered=%v stackLen=%d", rec.Code, gotPath, gotRecovered, gotStackLen)
	}

	// Nil PanicHandler falls back to HTTP 500 without panicking.
	recNil := httptest.NewRecorder()
	HandlePanics(nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("kaboom")
	})).ServeHTTP(recNil, httptest.NewRequest(http.MethodGet, "/", nil))
	if recNil.Code != http.StatusInternalServerError {
		t.Fatalf("nil handler status = %d, want 500", recNil.Code)
	}
}

func TestHandlePanics_RePanicsErrAbortHandler(t *testing.T) {
	h := HandlePanics(func(http.ResponseWriter, *http.Request, any, []byte) {
		t.Fatal("recover func should not be called for http.ErrAbortHandler")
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

func TestHandlePanics_NilNextFallsBackToNotFound(t *testing.T) {
	rec := httptest.NewRecorder()
	HandlePanics(func(http.ResponseWriter, *http.Request, any, []byte) {
		t.Fatal("PanicHandler must not be called for nil next")
	})(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("HandlePanics(fn)(nil) status = %d, want 404", rec.Code)
	}
}

func TestHandlePanics_NormalPassThrough(t *testing.T) {
	h := HandlePanics(func(http.ResponseWriter, *http.Request, any, []byte) {
		t.Fatal("PanicHandler must not be called on normal request")
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("ok"))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ok", nil))
	if rec.Code != http.StatusCreated || rec.Body.String() != "ok" {
		t.Fatalf("pass-through = (%d, %q), want (201, \"ok\")", rec.Code, rec.Body.String())
	}
}
