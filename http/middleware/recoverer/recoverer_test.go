package recoverer

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dustedcodes/go-pkg/logging/slogctx"
)

func TestHandlePanicsRecovers(t *testing.T) {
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
}

func TestHandlePanicsRePanicsErrAbortHandler(t *testing.T) {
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

func TestHandlePanicsNilNext(t *testing.T) {
	rec := httptest.NewRecorder()
	HandlePanics(func(http.ResponseWriter, *http.Request, any, []byte) {
		t.Fatal("PanicHandler must not be called for nil next")
	})(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("HandlePanics(fn)(nil) status = %d, want 404", rec.Code)
	}
}

func TestHandlePanicsPassThrough(t *testing.T) {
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

// requestWithLogger returns a GET request whose context logger writes text to buf.
func requestWithLogger(t *testing.T, buf *bytes.Buffer) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/boom", nil)
	return req.WithContext(slogctx.WithLogger(req.Context(), slog.New(slog.NewTextHandler(buf, nil))))
}

// expectAbort fails the test unless fn panics with http.ErrAbortHandler.
func expectAbort(t *testing.T, fn func()) {
	t.Helper()
	defer func() {
		err, ok := recover().(error)
		if !ok || !errors.Is(err, http.ErrAbortHandler) {
			t.Fatalf("recovered %v, want http.ErrAbortHandler", err)
		}
	}()
	fn()
}

func TestHandlePanicsDefaultLogsAndWrites500(t *testing.T) {
	var logs bytes.Buffer
	rec := httptest.NewRecorder()
	HandlePanics(nil)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("kaboom")
	})).ServeHTTP(rec, requestWithLogger(t, &logs))

	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "kaboom") {
		t.Fatalf("status=%d body=%q, want 500 without the panic value", rec.Code, rec.Body.String())
	}
	for _, want := range []string{"level=ERROR", `msg="panic recovered"`, "panic=kaboom", "stack=", "response.started=false"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log %q missing %q", logs.String(), want)
		}
	}
}

func TestHandlePanicsAfterResponseStartedAborts(t *testing.T) {
	partial := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial"))
		panic("late boom")
	})

	t.Run("default", func(t *testing.T) {
		var logs bytes.Buffer
		rec := httptest.NewRecorder()
		expectAbort(t, func() { HandlePanics(nil)(partial).ServeHTTP(rec, requestWithLogger(t, &logs)) })
		if rec.Code != http.StatusOK || rec.Body.String() != "partial" {
			t.Errorf("response = (%d, %q), want the untouched partial response", rec.Code, rec.Body.String())
		}
		if !strings.Contains(logs.String(), "panic=\"late boom\"") || !strings.Contains(logs.String(), "response.started=true") {
			t.Errorf("log %q does not report the late panic", logs.String())
		}
	})

	t.Run("custom handler still reports but cannot write", func(t *testing.T) {
		var reported any
		rec := httptest.NewRecorder()
		h := HandlePanics(func(w http.ResponseWriter, _ *http.Request, recovered any, _ []byte) {
			reported = recovered
			http.Error(w, "custom error page", http.StatusInternalServerError)
		})(partial)
		expectAbort(t, func() { h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil)) })
		if reported != "late boom" {
			t.Errorf("PanicHandler got %v, want late boom", reported)
		}
		if rec.Body.String() != "partial" {
			t.Errorf("body = %q, want the error page discarded", rec.Body.String())
		}
	})
}

// codesWriter records every status code, treating 1xx as informational like net/http
// does (httptest.ResponseRecorder treats them as final).
type codesWriter struct {
	header http.Header
	codes  []int
}

func (c *codesWriter) Header() http.Header       { return c.header }
func (*codesWriter) Write(b []byte) (int, error) { return len(b), nil }
func (c *codesWriter) WriteHeader(code int)      { c.codes = append(c.codes, code) }

func TestHandlePanicsInformationalStatusIsNotStarted(t *testing.T) {
	w := &codesWriter{header: http.Header{}}
	HandlePanics(nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusEarlyHints)
		panic("after early hints")
	})).ServeHTTP(w, requestWithLogger(t, new(bytes.Buffer)))
	if len(w.codes) != 2 || w.codes[1] != http.StatusInternalServerError {
		t.Fatalf("codes = %v, want [103 500]", w.codes)
	}
}

func TestHandlePanicsRePanicsWrappedErrAbortHandler(t *testing.T) {
	wrapped := fmt.Errorf("client went away: %w", http.ErrAbortHandler)
	h := HandlePanics(func(http.ResponseWriter, *http.Request, any, []byte) {
		t.Fatal("PanicHandler must not be called for a wrapped http.ErrAbortHandler")
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(wrapped) }))
	defer func() {
		// The original value keeps its wrapping message, unlike the bare sentinel.
		err, ok := recover().(error)
		if !ok || !errors.Is(err, http.ErrAbortHandler) || err.Error() != wrapped.Error() {
			t.Fatalf("re-panicked %v, want the original wrapped error %v", err, wrapped)
		}
	}()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
}
