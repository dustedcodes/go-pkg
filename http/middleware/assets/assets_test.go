package assets

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestAssets_BundlesServesAndDevModeRaceSafe(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.css"), []byte("body { color: #ffffff; }"), 0o600); err != nil {
		t.Fatalf("write css: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte("console.log( 1 + 2 );"), 0o600); err != nil {
		t.Fatalf("write js: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "robots.txt"), []byte("User-agent: *\n"), 0o600); err != nil {
		t.Fatalf("write txt: %v", err)
	}

	// Production mode with trailing slash in dirPath.
	mw, err := NewMiddleware(dir+string(os.PathSeparator), "public, max-age=3600", false, false)
	if err != nil {
		t.Fatalf("NewMiddleware failed: %v", err)
	}

	notFound := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	handler := mw.ServeFiles(notFound)

	// Serve CSS bundle.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, mw.CSS.VirtualFileName, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("CSS response: code=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec.Header().Get("Cache-Control") != "public, max-age=3600" {
		t.Errorf("Cache-Control = %q", rec.Header().Get("Cache-Control"))
	}

	// Serve static txt file.
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/robots.txt", nil))
	if rec2.Code != http.StatusOK || rec2.Body.String() != "User-agent: *\n" {
		t.Fatalf("robots.txt response: code=%d body=%q", rec2.Code, rec2.Body.String())
	}

	// Dev mode concurrent requests (verified under -race).
	devMW, err := NewMiddleware(dir, "", true, false)
	if err != nil {
		t.Fatalf("dev NewMiddleware failed: %v", err)
	}
	devHandler := devMW.ServeFiles(notFound)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for _, p := range []string{"/output.dev.css", "/output.dev.js", "/robots.txt"} {
				r := httptest.NewRecorder()
				devHandler.ServeHTTP(r, httptest.NewRequest(http.MethodGet, p, nil))
				if r.Code != http.StatusOK {
					t.Errorf("dev request %s failed with status %d", p, r.Code)
				}
			}
		})
	}
	wg.Wait()
}
