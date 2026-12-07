package redirect

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTrailingSlash_PreventsOpenRedirect(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := TrailingSlash(ok)

	// Normal trailing slash -> relative redirect without host injection.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://evil.com/blog/?page=2", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/blog?page=2" {
		t.Fatalf("Location = %q, want /blog?page=2", loc)
	}

	// Protocol-relative attack "//evil.com/" must not redirect to "//evil.com".
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "http://example.com//evil.com/", nil)
	h.ServeHTTP(rec2, req2)
	if loc := rec2.Header().Get("Location"); loc != "/evil.com" {
		t.Fatalf("Location = %q, want /evil.com", loc)
	}

	// POST preserves method via 308 Permanent Redirect.
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodPost, "http://example.com/submit/", nil)
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusPermanentRedirect {
		t.Fatalf("POST status = %d, want 308", rec3.Code)
	}
}

func TestForceHTTPS_AndHosts(t *testing.T) {
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	h := ForceHTTPS(true, "example.com")(ok)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/login?next=/app", nil)
	// Crafted RequestURI with @evil.com must not cause open redirect.
	req.RequestURI = "@evil.com/login"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "https://example.com/login?next=/app" {
		t.Fatalf("Location = %q", loc)
	}

	// Hosts redirect does not mutate r.Host and redirects cleanly.
	hostsMW := Hosts(map[string]string{"www.example.com": "example.com"}, true)(ok)
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "https://www.example.com/about", nil)
	hostsMW.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusMovedPermanently {
		t.Fatalf("status = %d, want 301", rec2.Code)
	}
	if loc := rec2.Header().Get("Location"); loc != "https://example.com/about" {
		t.Fatalf("Location = %q", loc)
	}
}
