package chain

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// recordingMiddleware returns a middleware that appends "<label>:before" and "<label>:after"
// to *log around the call to next.
func recordingMiddleware(log *[]string, label string) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			*log = append(*log, label+":before")
			next.ServeHTTP(w, r)
			*log = append(*log, label+":after")
		})
	}
}

// serve sends a GET / request to h and returns the recorded response.
func serve(t *testing.T, h http.Handler) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	return rec
}

func TestCompose_Order(t *testing.T) {
	var log []string
	h := Compose(recordingMiddleware(&log, "first"), recordingMiddleware(&log, "second"))(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { log = append(log, "handler") }),
	)
	serve(t, h)

	want := []string{"first:before", "second:before", "handler", "second:after", "first:after"}
	if !slices.Equal(log, want) {
		t.Fatalf("execution order = %v, want %v", log, want)
	}
}

func TestCompose_SkipsNilEntries(t *testing.T) {
	var log []string
	h := Compose(nil, recordingMiddleware(&log, "first"), nil, recordingMiddleware(&log, "second"), nil)(
		http.HandlerFunc(func(http.ResponseWriter, *http.Request) { log = append(log, "handler") }),
	)
	serve(t, h)

	want := []string{"first:before", "second:before", "handler", "second:after", "first:after"}
	if !slices.Equal(log, want) {
		t.Fatalf("execution order = %v, want %v", log, want)
	}
}

func TestCompose_Empty(t *testing.T) {
	for name, mw := range map[string]Middleware{
		"no args":   Compose(),
		"nil slice": Compose([]Middleware(nil)...),
		"only nils": Compose(nil, nil),
	} {
		t.Run(name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
			if rec := serve(t, mw(handler)); rec.Code != http.StatusTeapot {
				t.Fatalf("status = %d, want %d from the unwrapped handler", rec.Code, http.StatusTeapot)
			}
		})
	}
}

func TestCompose_ClonesInputSlice(t *testing.T) {
	var log []string
	mws := []Middleware{recordingMiddleware(&log, "orig")}
	composed := Compose(mws...)
	mws[0] = recordingMiddleware(&log, "mutated")

	serve(t, composed(http.NotFoundHandler()))
	if want := []string{"orig:before", "orig:after"}; !slices.Equal(log, want) {
		t.Fatalf("log = %v, want %v", log, want)
	}
}

func TestCompose_NilNextUsesNotFound(t *testing.T) {
	var log []string
	rec := serve(t, Compose(recordingMiddleware(&log, "mw"))(nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("nil next status = %d, want 404", rec.Code)
	}
	if want := []string{"mw:before", "mw:after"}; !slices.Equal(log, want) {
		t.Fatalf("log = %v, want %v", log, want)
	}
}

func TestCompose_NilReturningMiddlewareIsSkipped(t *testing.T) {
	nilReturning := func(http.Handler) http.Handler { return nil }
	h := Compose(nilReturning)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	if rec := serve(t, h); rec.Code != http.StatusOK {
		t.Fatalf("nil-returning middleware status = %d, want 200", rec.Code)
	}
}

func TestCompose_ReusableAcrossHandlers(t *testing.T) {
	header := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("X-Layer", "mw")
			next.ServeHTTP(w, r)
		})
	}
	composed := Compose(header)
	a := composed(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("a")) }))
	b := composed(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("b")) }))

	for _, tc := range []struct {
		h    http.Handler
		want string
	}{{a, "a"}, {b, "b"}, {a, "a"}} {
		rec := serve(t, tc.h)
		if rec.Body.String() != tc.want {
			t.Fatalf("body = %q, want %q", rec.Body.String(), tc.want)
		}
		if got := rec.Header().Values("X-Layer"); !slices.Equal(got, []string{"mw"}) {
			t.Fatalf("X-Layer = %v, want [mw] (middleware applied exactly once)", got)
		}
	}
}

func TestCompose_Concurrent(t *testing.T) {
	header := func(value string) Middleware {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Add("X-Layer", value)
				next.ServeHTTP(w, r)
			})
		}
	}
	composed := Compose(header("outer"), nil, header("inner"))

	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			h := composed(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
			for range 32 {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
				if got := strings.Join(rec.Header().Values("X-Layer"), ","); got != "outer,inner" || rec.Code != http.StatusOK {
					t.Errorf("got status %d, X-Layer %q; want 200, %q", rec.Code, got, "outer,inner")
					return
				}
			}
		})
	}
	wg.Wait()
}
