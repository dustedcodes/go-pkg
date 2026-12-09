package chain

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestCompose_OrderAndNilSkip(t *testing.T) {
	var order []string
	makeMW := func(label string) func(http.Handler) http.Handler {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				order = append(order, label)
				next.ServeHTTP(w, r)
			})
		}
	}

	h := Compose(makeMW("first"), nil, makeMW("second"))(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		order = append(order, "handler")
		w.WriteHeader(http.StatusOK)
	}))

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))

	want := []string{"first", "second", "handler"}
	if !slices.Equal(order, want) {
		t.Fatalf("execution order = %v, want %v", order, want)
	}
}

func TestCompose_ClonesSliceAndGuardsNilNext(t *testing.T) {
	var called []string
	mws := []Middleware{
		func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = append(called, "orig")
				next.ServeHTTP(w, r)
			})
		},
	}
	composed := Compose(mws...)
	mws[0] = func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = append(called, "mutated")
			next.ServeHTTP(w, r)
		})
	}

	rec := httptest.NewRecorder()
	composed(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("nil next status = %d, want 404", rec.Code)
	}
	if !slices.Equal(called, []string{"orig"}) {
		t.Fatalf("called = %v, want [orig]", called)
	}

	// A middleware returning nil must not replace next with nil.
	nilReturning := func(http.Handler) http.Handler { return nil }
	rec2 := httptest.NewRecorder()
	Compose(nilReturning)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("nil-returning middleware status = %d, want 200", rec2.Code)
	}
}
