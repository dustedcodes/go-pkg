package assets

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
)

func testFS() fstest.MapFS {
	return fstest.MapFS{
		"css/b.css":                     {Data: []byte("p { color: #ff0000; }")},
		"css/a.css":                     {Data: []byte("body { margin: 0px; }")},
		"js/app.js":                     {Data: []byte("function hello() { return 1 + 1; }")},
		"img/logo.png":                  {Data: []byte("\x89PNG fake")},
		"manifest.webmanifest":          {Data: []byte(`{"name":"x"}`)},
		".well-known/security.txt":      {Data: []byte("Contact: mailto:a@example.org")},
		".hidden.png":                   {Data: []byte("hidden")},
		".git/config.txt":               {Data: []byte("secret")},
		"notes.md":                      {Data: []byte("# not served")},
		"fonts/inter.woff2":             {Data: []byte("woff2")},
		"deep/nested/dir/favicon.ico":   {Data: []byte("ico")},
		"deep/nested/dir/data.unknown1": {Data: []byte("x")},
	}
}

func mustNew(tb testing.TB, fsys fs.FS, opts Options) *Middleware {
	tb.Helper()
	m, err := New(fsys, opts)
	if err != nil {
		tb.Fatalf("New: %v", err)
	}
	return m
}

var teapot = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })

func serve(h http.Handler, method, target string, header ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func quotedSHA(data []byte) string {
	sum := sha256.Sum256(data)
	return etag(sum[:])
}

func TestBundles(t *testing.T) {
	m := mustNew(t, testFS(), Options{CacheControl: "public, max-age=60"})
	h := m.Handler(teapot)

	css := m.CSSBundle()
	// Files are bundled in lexical path order: a.css before b.css.
	if got, want := string(css.Contents), "body{margin:0}p{color:red}"; got != want {
		t.Errorf("CSS contents = %q, want %q", got, want)
	}
	if css.ETag != quotedSHA(css.Contents) || css.Path != "/"+strings.Trim(css.ETag, `"`)+".css" {
		t.Errorf("CSS path/etag = %q/%q, want content-hashed", css.Path, css.ETag)
	}
	if m.CSSPath() != css.Path || m.JSPath() != m.JSBundle().Path {
		t.Error("path accessors disagree with bundle accessors")
	}

	for _, tc := range []struct {
		bundle      Bundle
		contentType string
	}{
		{css, cssContentType},
		{m.JSBundle(), jsContentType},
	} {
		rec := serve(h, http.MethodGet, tc.bundle.Path)
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), tc.bundle.Contents) {
			t.Fatalf("GET %s: code=%d body=%q", tc.bundle.Path, rec.Code, rec.Body)
		}
		hdr := rec.Header()
		if hdr.Get("Content-Type") != tc.contentType || hdr.Get("ETag") != tc.bundle.ETag {
			t.Errorf("GET %s headers = %v", tc.bundle.Path, hdr)
		}
		// Bundles are always immutable, whatever Options.CacheControl says.
		if cc := hdr.Get("Cache-Control"); cc != bundleCacheControl {
			t.Errorf("GET %s Cache-Control = %q, want %q", tc.bundle.Path, cc, bundleCacheControl)
		}

		if rec := serve(h, http.MethodGet, tc.bundle.Path, "If-None-Match", tc.bundle.ETag); rec.Code != http.StatusNotModified {
			t.Errorf("conditional GET %s = %d, want 304", tc.bundle.Path, rec.Code)
		}
		if rec := serve(h, http.MethodHead, tc.bundle.Path); rec.Code != http.StatusOK || rec.Body.Len() != 0 {
			t.Errorf("HEAD %s: code=%d bodyLen=%d", tc.bundle.Path, rec.Code, rec.Body.Len())
		}
	}
}

func TestBundleContentsAreCopies(t *testing.T) {
	m := mustNew(t, testFS(), Options{})
	b := m.CSSBundle()
	b.Contents[0] = 'X'
	if m.CSSBundle().Contents[0] == 'X' {
		t.Error("CSSBundle returned the internal slice")
	}
	j := m.JSBundle()
	j.Contents[0] = 'X'
	if m.JSBundle().Contents[0] == 'X' {
		t.Error("JSBundle returned the internal slice")
	}
}

func TestStaticFiles(t *testing.T) {
	fsys := testFS()
	m := mustNew(t, fsys, Options{CacheControl: "public, max-age=60"})
	h := m.Handler(teapot)

	tests := []struct {
		path, contentType string
	}{
		{"/img/logo.png", "image/png"},
		{"/manifest.webmanifest", "application/json; charset=utf-8"},
		{"/.well-known/security.txt", "text/plain; charset=utf-8"},
		{"/fonts/inter.woff2", "font/woff2"},
		{"/deep/nested/dir/favicon.ico", "image/x-icon"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			data := fsys[strings.TrimPrefix(tt.path, "/")].Data
			rec := serve(h, http.MethodGet, tt.path)
			if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), data) {
				t.Fatalf("code=%d body=%q", rec.Code, rec.Body)
			}
			hdr := rec.Header()
			if hdr.Get("Content-Type") != tt.contentType {
				t.Errorf("Content-Type = %q, want %q", hdr.Get("Content-Type"), tt.contentType)
			}
			if hdr.Get("Cache-Control") != "public, max-age=60" {
				t.Errorf("Cache-Control = %q, want Options.CacheControl", hdr.Get("Cache-Control"))
			}
			// MapFS (like embed.FS) has no modification times, so the ETag
			// is what makes revalidation possible.
			if hdr.Get("ETag") != quotedSHA(data) {
				t.Errorf("ETag = %q, want %q", hdr.Get("ETag"), quotedSHA(data))
			}
			if rec := serve(h, http.MethodGet, tt.path, "If-None-Match", quotedSHA(data)); rec.Code != http.StatusNotModified {
				t.Errorf("conditional GET = %d, want 304", rec.Code)
			}
		})
	}

	for _, p := range []string{"/.hidden.png", "/.git/config.txt", "/notes.md", "/deep/nested/dir/data.unknown1", "/css/a.css", "/missing.png", "/"} {
		if rec := serve(h, http.MethodGet, p); rec.Code != http.StatusTeapot {
			t.Errorf("GET %s = %d, want it passed to next", p, rec.Code)
		}
	}
}

func TestStaticFilesWithoutCacheControl(t *testing.T) {
	m := mustNew(t, testFS(), Options{})
	if cc := serve(m.Handler(nil), http.MethodGet, "/img/logo.png").Header().Get("Cache-Control"); cc != "" {
		t.Errorf("Cache-Control = %q, want none", cc)
	}
}

func TestMethodNotAllowed(t *testing.T) {
	m := mustNew(t, testFS(), Options{})
	h := m.Handler(teapot)
	for _, p := range []string{m.CSSPath(), m.JSPath(), "/img/logo.png"} {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
			rec := serve(h, method, p)
			if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
				t.Errorf("%s %s: code=%d Allow=%q", method, p, rec.Code, rec.Header().Get("Allow"))
			}
		}
	}
}

func TestBuiltInMIMETypes(t *testing.T) {
	want := map[string]string{
		".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
		".gif": "image/gif", ".webp": "image/webp", ".avif": "image/avif", ".ico": "image/x-icon",
		".woff2": "font/woff2", ".woff": "font/woff", ".ttf": "font/ttf", ".otf": "font/otf",
		".wasm": "application/wasm", ".txt": "text/plain; charset=utf-8",
		".xml": "application/xml; charset=utf-8", ".json": "application/json; charset=utf-8",
		".webmanifest": "application/json; charset=utf-8",
	}
	fsys := fstest.MapFS{}
	for ext := range want {
		fsys["file"+strings.ToUpper(ext)] = &fstest.MapFile{Data: []byte("x")}
	}
	h := mustNew(t, fsys, Options{}).Handler(nil)
	for ext, ct := range want {
		rec := serve(h, http.MethodGet, "/file"+strings.ToUpper(ext))
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != ct {
			t.Errorf("%s: code=%d Content-Type=%q, want %q", ext, rec.Code, rec.Header().Get("Content-Type"), ct)
		}
	}
	if _, ok := staticContentType(".html"); ok {
		t.Error(".html must not be served as a static asset by default")
	}
}

func TestExtraMIMETypes(t *testing.T) {
	fsys := testFS()
	fsys["doc.pdf"] = &fstest.MapFile{Data: []byte("%PDF-1.4")}
	fsys["data.unknown1"] = &fstest.MapFile{Data: []byte("x")}
	m := mustNew(t, fsys, Options{ExtraMIMETypes: map[string]string{
		".css":   "text/plain",      // ignored: CSS is always bundled
		"js":     "text/plain",      // ignored
		"PDF":    "application/pdf", // normalized to ".pdf"
		".png":   "image/x-custom",  // overrides the built-in type
		"":       "ignored/empty-key",
		".blank": "  ",
	}})
	if m.CSSPath() == "" || m.JSPath() == "" {
		t.Error(".css/.js must stay bundled even when listed in ExtraMIMETypes")
	}
	h := m.Handler(teapot)
	if rec := serve(h, http.MethodGet, "/doc.pdf"); rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/pdf" {
		t.Errorf("doc.pdf: code=%d ct=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if ct := serve(h, http.MethodGet, "/img/logo.png").Header().Get("Content-Type"); ct != "image/x-custom" {
		t.Errorf("logo.png Content-Type = %q, want override", ct)
	}
	if rec := serve(h, http.MethodGet, "/css/a.css"); rec.Code != http.StatusTeapot {
		t.Errorf("/css/a.css = %d, want passed to next", rec.Code)
	}
}

func TestEmptyFS(t *testing.T) {
	m := mustNew(t, fstest.MapFS{}, Options{})
	if m.CSSPath() != "" || m.JSPath() != "" || m.CSSBundle().Path != "" {
		t.Error("expected empty bundles")
	}
	if rec := serve(m.Handler(teapot), http.MethodGet, "/"); rec.Code != http.StatusTeapot {
		t.Errorf("code = %d, want passed to next", rec.Code)
	}
}

func writeFile(tb testing.TB, dir, name, data string) {
	tb.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		tb.Fatal(err)
	}
}

func openRoot(tb testing.TB, dir string) fs.FS {
	tb.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = root.Close() })
	return root.FS()
}

func TestDevMode(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.css", "body { color: #000000; }")
	writeFile(t, dir, "app.js", "var a = 1;")
	m := mustNew(t, openRoot(t, dir), Options{DevMode: true, CacheControl: "public, max-age=60"})
	h := m.Handler(teapot)

	if m.CSSPath() != "/output.dev.css" || m.JSPath() != "/output.dev.js" {
		t.Fatalf("dev paths = %q, %q", m.CSSPath(), m.JSPath())
	}
	rec := serve(h, http.MethodGet, "/output.dev.css")
	if rec.Body.String() != "body{color:#000}" || rec.Header().Get("Cache-Control") != devCacheControl {
		t.Errorf("dev CSS: body=%q cc=%q", rec.Body, rec.Header().Get("Cache-Control"))
	}

	// Edits and new files are picked up on the next asset request.
	writeFile(t, dir, "app.css", "body { color: #ffffff; }")
	writeFile(t, dir, "new.png", "png")
	if body := serve(h, http.MethodGet, "/output.dev.css").Body.String(); body != "body{color:#fff}" {
		t.Errorf("dev CSS after edit = %q", body)
	}
	rec = serve(h, http.MethodGet, "/new.png")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != devCacheControl {
		t.Errorf("new.png: code=%d cc=%q", rec.Code, rec.Header().Get("Cache-Control"))
	}

	// A broken asset fails asset requests but never page requests.
	writeFile(t, dir, "app.js", "function (")
	if rec := serve(h, http.MethodGet, "/output.dev.js"); rec.Code != http.StatusInternalServerError {
		t.Errorf("broken JS: code = %d, want 500", rec.Code)
	}
	for _, p := range []string{"/", "/about", "/blog/post.html"} {
		if rec := serve(h, http.MethodGet, p); rec.Code != http.StatusTeapot {
			t.Errorf("page %s with broken JS = %d, want passed to next", p, rec.Code)
		}
	}
}

func TestDevModeConcurrent(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "app.css", "body { color: #000000; }")
	writeFile(t, dir, "logo.png", "png")
	m := mustNew(t, openRoot(t, dir), Options{DevMode: true})
	h := m.Handler(teapot)

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 10 {
				switch i % 3 {
				case 0:
					if rec := serve(h, http.MethodGet, "/output.dev.css"); rec.Code != http.StatusOK {
						t.Errorf("css: %d", rec.Code)
					}
				case 1:
					if rec := serve(h, http.MethodGet, "/logo.png"); rec.Code != http.StatusOK {
						t.Errorf("png: %d", rec.Code)
					}
				default:
					_, _, _ = m.CSSPath(), m.CSSBundle(), m.JSBundle()
				}
			}
		})
	}
	wg.Wait()
}

func TestOSRootConfinement(t *testing.T) {
	outside := t.TempDir()
	writeFile(t, outside, "secret.css", "body { color: red; }")
	writeFile(t, outside, "secret.png", "secret")

	for _, name := range []string{"escape.css", "escape.png"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(outside, "secret"+filepath.Ext(name))
			if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
			if _, err := New(openRoot(t, dir), Options{}); !errors.Is(err, ErrBuild) {
				t.Errorf("New with escaping symlink err = %v, want ErrBuild", err)
			}
		})
	}

	// A symlink to a directory inside the root with a static extension is not served.
	dir := t.TempDir()
	writeFile(t, dir, "realdir/file.txt", "x")
	if err := os.Symlink("realdir", filepath.Join(dir, "fake.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	m := mustNew(t, openRoot(t, dir), Options{})
	h := m.Handler(teapot)
	if rec := serve(h, http.MethodGet, "/fake.txt"); rec.Code != http.StatusTeapot {
		t.Errorf("symlink-to-dir = %d, want passed to next", rec.Code)
	}
	if rec := serve(h, http.MethodGet, "/realdir/file.txt"); rec.Code != http.StatusOK {
		t.Errorf("realdir/file.txt = %d, want 200", rec.Code)
	}
}

// controlFS wraps a MapFS so tests can make Open or Read fail or hide Seek.
// It only exposes Open, so every read goes through it.
type controlFS struct {
	files     fstest.MapFS
	failOpen  atomic.Bool
	failRead  atomic.Bool
	noSeeking bool
}

var errInjected = errors.New("injected failure")

func (c *controlFS) Open(name string) (fs.File, error) {
	if c.failOpen.Load() && name != "." {
		return nil, errInjected
	}
	f, err := c.files.Open(name)
	wrap := c.noSeeking || c.failRead.Load()
	if err != nil || !wrap {
		return f, err
	}
	if info, err := f.Stat(); err == nil && info.IsDir() {
		return f, nil
	}
	return &plainFile{File: f, fail: c.failRead.Load()}, nil
}

// plainFile hides io.Seeker and can fail reads.
type plainFile struct {
	fs.File
	fail bool
}

func (p *plainFile) Read(b []byte) (int, error) {
	if p.fail {
		return 0, errInjected
	}
	return p.File.Read(b)
}

func TestFSWithoutSeek(t *testing.T) {
	fsys := &controlFS{files: testFS(), noSeeking: true}
	m := mustNew(t, fsys, Options{})
	h := m.Handler(nil)
	rec := serve(h, http.MethodGet, "/img/logo.png")
	if rec.Code != http.StatusOK || rec.Body.String() != "\x89PNG fake" {
		t.Errorf("non-seekable file: code=%d body=%q", rec.Code, rec.Body)
	}

	fsys.failRead.Store(true)
	if rec := serve(h, http.MethodGet, "/img/logo.png"); rec.Code != http.StatusInternalServerError {
		t.Errorf("read failure = %d, want 500", rec.Code)
	}
	fsys.failRead.Store(false)
	fsys.failOpen.Store(true)
	if rec := serve(h, http.MethodGet, "/img/logo.png"); rec.Code != http.StatusNotFound {
		t.Errorf("open failure = %d, want 404", rec.Code)
	}
}

func TestFileReplacedByDirectoryAfterBuild(t *testing.T) {
	fsys := testFS()
	h := mustNew(t, fsys, Options{}).Handler(teapot)
	delete(fsys, "img/logo.png")
	fsys["img/logo.png/inner.txt"] = &fstest.MapFile{Data: []byte("x")}
	if rec := serve(h, http.MethodGet, "/img/logo.png"); rec.Code != http.StatusNotFound {
		t.Errorf("code = %d, want 404", rec.Code)
	}
}

func TestNewErrors(t *testing.T) {
	if _, err := New(nil, Options{}); !errors.Is(err, ErrNilFS) {
		t.Errorf("New(nil) err = %v, want ErrNilFS", err)
	}

	for _, name := range []string{"open", "read"} {
		t.Run(name, func(t *testing.T) {
			fsys := &controlFS{files: testFS()}
			fsys.failOpen.Store(name == "open")
			fsys.failRead.Store(name == "read")
			_, err := New(fsys, Options{})
			if !errors.Is(err, ErrBuild) || !errors.Is(err, errInjected) {
				t.Errorf("err = %v, want ErrBuild wrapping the FS error", err)
			}
		})
	}

	t.Run("css read", func(t *testing.T) {
		fsys := &controlFS{files: fstest.MapFS{"a.css": {Data: []byte("x")}}}
		fsys.failRead.Store(true)
		if _, err := New(fsys, Options{}); !errors.Is(err, ErrBuild) {
			t.Errorf("err = %v, want ErrBuild", err)
		}
	})

	t.Run("minify", func(t *testing.T) {
		_, err := New(fstest.MapFS{"bad.js": {Data: []byte("function (")}}, Options{})
		if !errors.Is(err, ErrBuild) || !strings.Contains(err.Error(), "text/javascript") {
			t.Errorf("err = %v, want ErrBuild naming text/javascript", err)
		}
	})
}

func TestLogging(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	mustNew(t, testFS(), Options{Logger: logger})
	out := buf.String()
	if strings.Count(out, "\n") != 1 || !strings.Contains(out, `msg="Built assets"`) || !strings.Contains(out, "files=5") {
		t.Errorf("Info log = %q, want one build summary", out)
	}

	buf.Reset()
	debug := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	mustNew(t, testFS(), Options{Logger: debug})
	for _, want := range []string{"Indexing static asset", "Bundling asset", "Skipping unsupported file extension"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("Debug log missing %q", want)
		}
	}
}

func TestNilAndZeroValueMiddleware(t *testing.T) {
	var m *Middleware
	if m.CSSPath() != "" || m.JSPath() != "" || m.CSSBundle().Path != "" || m.JSBundle().Path != "" {
		t.Error("nil Middleware accessors must return empty values")
	}
	if rec := serve(m.Handler(teapot), http.MethodGet, "/x.png"); rec.Code != http.StatusTeapot {
		t.Errorf("nil Middleware: code = %d, want passed to next", rec.Code)
	}
	if rec := serve(m.Handler(nil), http.MethodGet, "/"); rec.Code != http.StatusNotFound {
		t.Errorf("nil Middleware with nil next: code = %d, want 404", rec.Code)
	}
	var zero Middleware
	if rec := serve(zero.Handler(teapot), http.MethodGet, "/x.png"); rec.Code != http.StatusTeapot {
		t.Errorf("zero-value Middleware: code = %d, want passed to next", rec.Code)
	}
}
