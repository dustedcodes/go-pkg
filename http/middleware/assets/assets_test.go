package assets

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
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
	mw, err := New(dir+string(os.PathSeparator), Options{CacheControl: "public, max-age=3600"})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	notFound := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	handler := mw.Handler(notFound)

	// Serve CSS bundle.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, mw.CSSPath(), nil))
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

	// Dev mode concurrent requests + race-free CSSPath/JSPath reads (verified under -race).
	devMW, err := New(dir, Options{DevMode: true})
	if err != nil {
		t.Fatalf("dev New failed: %v", err)
	}
	devHandler := devMW.Handler(notFound)

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for _, p := range []string{"/output.dev.css", "/output.dev.js", "/robots.txt"} {
				_ = devMW.CSSPath()
				_ = devMW.JSPath()
				_ = devMW.CSSBundle()
				_ = devMW.JSBundle()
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

func TestAssets_ValidationMethodsAndOptions(t *testing.T) {
	if _, err := New("", Options{}); err == nil {
		t.Fatal("expected error for empty dirPath")
	}
	if _, err := New("   ", Options{}); err == nil {
		t.Fatal("expected error for whitespace dirPath")
	}

	fsys := fstest.MapFS{
		"a.js":                           &fstest.MapFile{Data: []byte("const a = 1 // trailing comment without newline")},
		"b.js":                           &fstest.MapFile{Data: []byte("(function(){ console.log(a) })()")},
		"doc.pdf":                        &fstest.MapFile{Data: []byte("%PDF-1.4")},
		"font.ttf":                       &fstest.MapFile{Data: []byte{0x00, 0x01}},
		".config/creds.json":             &fstest.MapFile{Data: []byte(`{"secret":"nope"}`)},
		".secret.txt":                    &fstest.MapFile{Data: []byte("hidden")},
		".well-known/security.txt":       &fstest.MapFile{Data: []byte("Contact: mailto:sec@example.com\n")},
		".well-known/.hidden-nested.txt": &fstest.MapFile{Data: []byte("nested-hidden")},
	}
	mw, err := NewFS(fsys, Options{
		CacheControl:   "public, max-age=3600",
		ExtraMIMETypes: map[string]string{".pdf": "application/pdf"},
	})
	if err != nil {
		t.Fatalf("NewFS failed: %v", err)
	}
	notFound := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	handler := mw.Handler(notFound)

	// POST to JS bundle and static file must both be rejected with 405.
	recPost := httptest.NewRecorder()
	handler.ServeHTTP(recPost, httptest.NewRequest(http.MethodPost, mw.JSPath(), nil))
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST bundle status = %d, want 405", recPost.Code)
	}
	recPostStatic := httptest.NewRecorder()
	handler.ServeHTTP(recPostStatic, httptest.NewRequest(http.MethodPost, "/doc.pdf", nil))
	if recPostStatic.Code != http.StatusMethodNotAllowed || recPostStatic.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST static status = %d Allow=%q, want 405 GET, HEAD", recPostStatic.Code, recPostStatic.Header().Get("Allow"))
	}

	// Trailing line comment in a.js must not swallow the separator before b.js.
	if js := string(mw.JSBundle().Contents); !strings.Contains(js, "console.log(a)") {
		t.Fatalf("bundled JS lost second file after trailing comment: %q", js)
	}

	// HEAD to JS bundle returns 200 with empty body and ETag.
	recHead := httptest.NewRecorder()
	handler.ServeHTTP(recHead, httptest.NewRequest(http.MethodHead, mw.JSPath(), nil))
	if recHead.Code != http.StatusOK || recHead.Body.Len() != 0 || recHead.Header().Get("ETag") == "" {
		t.Fatalf("HEAD bundle: code=%d bodyLen=%d etag=%q", recHead.Code, recHead.Body.Len(), recHead.Header().Get("ETag"))
	}

	// Conditional GET with matching ETag returns 304.
	rec304 := httptest.NewRecorder()
	req304 := httptest.NewRequest(http.MethodGet, mw.JSPath(), nil)
	req304.Header.Set("If-None-Match", recHead.Header().Get("ETag"))
	handler.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("conditional GET status = %d, want 304", rec304.Code)
	}

	// Extra MIME type (.pdf) and newly supported built-in type (.ttf) are served.
	recPDF := httptest.NewRecorder()
	handler.ServeHTTP(recPDF, httptest.NewRequest(http.MethodGet, "/doc.pdf", nil))
	if recPDF.Code != http.StatusOK || recPDF.Header().Get("Content-Type") != "application/pdf" {
		t.Fatalf("pdf response: code=%d ct=%q", recPDF.Code, recPDF.Header().Get("Content-Type"))
	}
	recTTF := httptest.NewRecorder()
	handler.ServeHTTP(recTTF, httptest.NewRequest(http.MethodGet, "/font.ttf", nil))
	if recTTF.Code != http.StatusOK || recTTF.Header().Get("Content-Type") != "font/ttf" {
		t.Fatalf("ttf response: code=%d ct=%q", recTTF.Code, recTTF.Header().Get("Content-Type"))
	}

	// Hidden files and directories are skipped, except .well-known.
	for _, hiddenPath := range []string{"/.config/creds.json", "/.secret.txt", "/.well-known/.hidden-nested.txt"} {
		recHidden := httptest.NewRecorder()
		handler.ServeHTTP(recHidden, httptest.NewRequest(http.MethodGet, hiddenPath, nil))
		if recHidden.Code != http.StatusNotFound {
			t.Errorf("hidden path %q returned %d, want 404", hiddenPath, recHidden.Code)
		}
	}
	recWK := httptest.NewRecorder()
	handler.ServeHTTP(recWK, httptest.NewRequest(http.MethodGet, "/.well-known/security.txt", nil))
	if recWK.Code != http.StatusOK || !strings.Contains(recWK.Body.String(), "sec@example.com") {
		t.Fatalf(".well-known/security.txt response: code=%d body=%q", recWK.Code, recWK.Body.String())
	}
}

func TestAssets_FSAndEmptyJSBundle(t *testing.T) {
	if _, err := NewFS(nil, Options{}); err == nil {
		t.Fatal("expected error for nil fsys")
	}

	fsys := fstest.MapFS{
		"output.css":  &fstest.MapFile{Data: []byte("body { color: #000000; }")},
		"robots.txt":  &fstest.MapFile{Data: []byte("User-agent: *\n")},
		"favicon.ico": &fstest.MapFile{Data: []byte{0x00, 0x01, 0x02}},
	}

	mw, err := NewFS(fsys, Options{CacheControl: "public, max-age=3600"})
	if err != nil {
		t.Fatalf("NewFS failed: %v", err)
	}

	if mw.CSSPath() == "" {
		t.Fatal("expected non-empty CSSPath")
	}
	if jsB := mw.JSBundle(); jsB.Path != "" || len(jsB.Contents) != 0 {
		t.Fatalf("expected empty JS bundle when no .js files exist, got %q (%d bytes)", jsB.Path, len(jsB.Contents))
	}

	notFound := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	handler := mw.Handler(notFound)

	// Serve embedded CSS bundle.
	recCSS := httptest.NewRecorder()
	handler.ServeHTTP(recCSS, httptest.NewRequest(http.MethodGet, mw.CSSPath(), nil))
	if recCSS.Code != http.StatusOK || !strings.Contains(recCSS.Header().Get("Content-Type"), "text/css") {
		t.Fatalf("CSS response: code=%d ct=%q", recCSS.Code, recCSS.Header().Get("Content-Type"))
	}
	if recCSS.Header().Get("Cache-Control") != "public, max-age=3600" {
		t.Errorf("Cache-Control = %q", recCSS.Header().Get("Cache-Control"))
	}

	// Serve embedded static file.
	recTxt := httptest.NewRecorder()
	handler.ServeHTTP(recTxt, httptest.NewRequest(http.MethodGet, "/robots.txt", nil))
	if recTxt.Code != http.StatusOK || recTxt.Body.String() != "User-agent: *\n" {
		t.Fatalf("robots.txt response: code=%d body=%q", recTxt.Code, recTxt.Body.String())
	}

	// Unknown route passes through to next handler.
	recMiss := httptest.NewRecorder()
	handler.ServeHTTP(recMiss, httptest.NewRequest(http.MethodGet, "/missing", nil))
	if recMiss.Code != http.StatusNotFound {
		t.Fatalf("missing path status = %d, want 404", recMiss.Code)
	}

	// DevMode is ignored by NewFS: bundle paths stay content-hashed and Cache-Control is preserved.
	mwDev, err := NewFS(fsys, Options{DevMode: true, CacheControl: "public, max-age=3600"})
	if err != nil {
		t.Fatalf("NewFS(DevMode) failed: %v", err)
	}
	if mwDev.CSSPath() == "/output.dev.css" || mwDev.CSSPath() != mw.CSSPath() {
		t.Fatalf("NewFS(DevMode) CSSPath = %q, want content-hashed %q", mwDev.CSSPath(), mw.CSSPath())
	}
	recDevCSS := httptest.NewRecorder()
	mwDev.Handler(nil).ServeHTTP(recDevCSS, httptest.NewRequest(http.MethodGet, mwDev.CSSPath(), nil))
	if recDevCSS.Code != http.StatusOK || recDevCSS.Header().Get("Cache-Control") != "public, max-age=3600" {
		t.Fatalf("NewFS(DevMode) response: code=%d cc=%q", recDevCSS.Code, recDevCSS.Header().Get("Cache-Control"))
	}
}

func TestAssets_RejectsSymlinkEscapeAndHandlesZeroValueMiddleware(t *testing.T) {
	// Zero-value Middleware.Handler must pass through safely without panicking.
	var zeroMW Middleware
	recZero := httptest.NewRecorder()
	zeroMW.Handler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})).ServeHTTP(recZero, httptest.NewRequest(http.MethodGet, "/anything", nil))
	if recZero.Code != http.StatusTeapot {
		t.Fatalf("zero-value Middleware status = %d, want 418", recZero.Code)
	}

	// Symlink escaping dirPath for .css/.js bundling must fail closed.
	outside := t.TempDir()
	secretFile := filepath.Join(outside, "secret.css")
	if err := os.WriteFile(secretFile, []byte("body { color: red; }"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	assetDir := t.TempDir()
	if err := os.Symlink(secretFile, filepath.Join(assetDir, "escape.css")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := New(assetDir, Options{}); err == nil {
		t.Fatal("expected New to reject CSS symlink escaping asset directory")
	}
}

func TestAssets_DirSymlink404_RelativeDirPathAndExtraMIMETypes(t *testing.T) {
	// Symlink to a directory with a static extension returns 404 rather than EISDIR.
	dir := t.TempDir()
	subDir := filepath.Join(dir, "realdir")
	if err := os.Mkdir(subDir, 0o750); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.css"), []byte("body { color: #000000; }"), 0o600); err != nil {
		t.Fatalf("write css: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "doc.pdf"), []byte("%PDF-1.4"), 0o600); err != nil {
		t.Fatalf("write pdf: %v", err)
	}
	if err := os.Symlink(subDir, filepath.Join(dir, "fake.txt")); err == nil {
		mw, err := New(dir, Options{})
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}
		rec := httptest.NewRecorder()
		mw.Handler(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/fake.txt", nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("symlink-to-dir static asset status = %d, want 404", rec.Code)
		}
	}

	// ExtraMIMETypes ignores .css/.js (preserving bundling) and normalizes custom extensions.
	mwExtra, err := New(dir, Options{
		ExtraMIMETypes: map[string]string{
			".css": "text/plain",
			"js":   "text/plain",
			"PDF":  "application/pdf",
		},
	})
	if err != nil {
		t.Fatalf("New(ExtraMIMETypes) failed: %v", err)
	}
	if mwExtra.CSSPath() == "" {
		t.Error("expected .css to remain bundled even when listed in ExtraMIMETypes")
	}
	recPDF := httptest.NewRecorder()
	mwExtra.Handler(nil).ServeHTTP(recPDF, httptest.NewRequest(http.MethodGet, "/doc.pdf", nil))
	if recPDF.Code != http.StatusOK || recPDF.Header().Get("Content-Type") != "application/pdf" {
		t.Errorf("doc.pdf response: code=%d ct=%q", recPDF.Code, recPDF.Header().Get("Content-Type"))
	}

	// Relative dirPath resolves to an absolute path and survives os.Chdir.
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	t.Chdir(dir)
	mwRel, err := New(".", Options{})
	if err != nil {
		t.Fatalf("New(\".\") failed: %v", err)
	}
	t.Chdir(origWD)
	if !filepath.IsAbs(mwRel.dirPath) {
		t.Errorf("dirPath = %q, want absolute path", mwRel.dirPath)
	}
}
