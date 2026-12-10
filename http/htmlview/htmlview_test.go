package htmlview

import (
	"errors"
	"html/template"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
)

const (
	layoutHTML = `{{define "layout"}}<html>{{template "body" .}}</html>{{end}}`
	pageHTML   = `{{define "body"}}<h1>{{.Title}}</h1>{{end}}`
)

type page struct{ Title string }

func testFS() fstest.MapFS {
	return fstest.MapFS{
		"templates/layout.html": {Data: []byte(layoutHTML)},
		"templates/page.html":   {Data: []byte(pageHTML)},
	}
}

func newRenderer(tb testing.TB, fsys fstest.MapFS, hotReload bool) *Renderer {
	tb.Helper()
	r, err := New(Options{
		FS:            fsys,
		HotReload:     hotReload,
		LayoutName:    "layout",
		TemplateFiles: map[string][]string{"home": {"templates/layout.html", "templates/page.html"}},
	})
	if err != nil {
		tb.Fatalf("New: %v", err)
	}
	return r
}

func TestWriteView(t *testing.T) {
	for _, hotReload := range []bool{false, true} {
		r := newRenderer(t, testFS(), hotReload)
		rec := httptest.NewRecorder()
		if err := r.WriteView(rec, http.StatusCreated, "home", page{"Hello"}); err != nil {
			t.Fatalf("WriteView(hotReload=%v): %v", hotReload, err)
		}
		if rec.Code != http.StatusCreated {
			t.Errorf("status = %d, want 201", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Errorf("Content-Type = %q", ct)
		}
		if got := rec.Body.String(); got != "<html><h1>Hello</h1></html>" {
			t.Errorf("body = %q", got)
		}
	}
}

func TestWriteViewKeepsExistingContentType(t *testing.T) {
	r := newRenderer(t, testFS(), false)
	rec := httptest.NewRecorder()
	rec.Header().Set("Content-Type", "application/xhtml+xml")
	if err := r.WriteView(rec, http.StatusOK, "home", page{"x"}); err != nil {
		t.Fatalf("WriteView: %v", err)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/xhtml+xml" {
		t.Errorf("Content-Type = %q, want the handler's own value", ct)
	}
}

func TestRenderEscapesModel(t *testing.T) {
	r := newRenderer(t, testFS(), false)
	out, err := r.Render("home", page{`<script>alert("x")</script>`})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if strings.Contains(string(out), "<script>") {
		t.Fatalf("model was not escaped: %s", out)
	}
	if want := "<h1>&lt;script&gt;alert(&#34;x&#34;)&lt;/script&gt;</h1>"; !strings.Contains(string(out), want) {
		t.Errorf("output = %s, want it to contain %s", out, want)
	}
}

func TestRenderWithFuncs(t *testing.T) {
	r, err := New(Options{
		FS:            fstest.MapFS{"l.html": {Data: []byte(`{{define "layout"}}<p>{{upper .}}</p>{{end}}`)}},
		LayoutName:    "layout",
		Funcs:         template.FuncMap{"upper": strings.ToUpper},
		TemplateFiles: map[string][]string{"home": {"l.html"}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if out, err := r.Render("home", "hello"); err != nil || string(out) != "<p>HELLO</p>" {
		t.Errorf("Render = (%q, %v), want <p>HELLO</p>", out, err)
	}
}

func TestOSRootFS(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "templates"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"layout.html": layoutHTML, "page.html": pageHTML} {
		if err := os.WriteFile(filepath.Join(dir, "templates", name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "secret.html"), []byte(`{{define "body"}}secret{{end}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(filepath.Join(dir, "templates"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })

	r, err := New(Options{
		FS:            root.FS(),
		HotReload:     true,
		LayoutName:    "layout",
		TemplateFiles: map[string][]string{"home": {"layout.html", "page.html"}},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	out, err := r.Render("home", page{"Disk"})
	if err != nil || string(out) != "<html><h1>Disk</h1></html>" {
		t.Errorf("Render = (%q, %v)", out, err)
	}

	// Hot reload picks up changes on disk.
	err = os.WriteFile(filepath.Join(dir, "templates", "page.html"), []byte(`{{define "body"}}<h2>{{.Title}}</h2>{{end}}`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	out, err = r.Render("home", page{"Disk"})
	if err != nil || string(out) != "<html><h2>Disk</h2></html>" {
		t.Errorf("Render after edit = (%q, %v)", out, err)
	}

	// Paths cannot escape the root.
	_, err = New(Options{
		FS:            root.FS(),
		LayoutName:    "layout",
		TemplateFiles: map[string][]string{"home": {"layout.html", "../secret.html"}},
	})
	if !errors.Is(err, ErrParseTemplate) {
		t.Errorf("New with ../ path err = %v, want ErrParseTemplate", err)
	}
}

func TestNewErrors(t *testing.T) {
	fsys := fstest.MapFS{
		"layout.html":   {Data: []byte(`{{define "layout"}}<p>{{template "body" .}}</p>{{end}}`)},
		"bad.html":      {Data: []byte(`{{define "body"}}{{.Unclosed{{end}}`)},
		"nolayout.html": {Data: []byte(`{{define "other"}}x{{end}}`)},
	}
	views := func(files ...string) map[string][]string { return map[string][]string{"home": files} }
	tests := []struct {
		name string
		opts Options
		want error
		msg  string
	}{
		{"nil FS", Options{LayoutName: "layout"}, ErrInvalidOptions, "FS must not be nil"},
		{"empty layout name", Options{FS: fsys}, ErrInvalidOptions, "LayoutName must not be empty"},
		{"empty file list", Options{FS: fsys, LayoutName: "layout", TemplateFiles: views()}, ErrInvalidOptions, `view "home" has no template files`},
		{"parse failure", Options{FS: fsys, LayoutName: "layout", TemplateFiles: views("layout.html", "bad.html")}, ErrParseTemplate, `"home"`},
		{"missing file", Options{FS: fsys, LayoutName: "layout", TemplateFiles: views("missing.html")}, ErrParseTemplate, `"home"`},
		{"layout not defined", Options{FS: fsys, LayoutName: "layout", TemplateFiles: views("nolayout.html")}, ErrParseTemplate, `layout "layout" is not defined`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := New(tt.opts)
			if !errors.Is(err, tt.want) {
				t.Fatalf("New() error = %v, want %v", err, tt.want)
			}
			if !strings.Contains(err.Error(), tt.msg) {
				t.Errorf("New() error = %q, want it to contain %q", err, tt.msg)
			}
			if r != nil {
				t.Error("New() returned a Renderer with an error")
			}
		})
	}
}

func TestNewClonesOptions(t *testing.T) {
	fsys := testFS()
	files := []string{"templates/layout.html", "templates/page.html"}
	opts := Options{FS: fsys, HotReload: true, LayoutName: "layout", TemplateFiles: map[string][]string{"home": files}}
	r, err := New(opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	files[1] = "missing.html"
	opts.TemplateFiles["other"] = files
	if _, err := r.Render("home", page{"x"}); err != nil {
		t.Errorf("Render after mutating options: %v", err)
	}
	if _, err := r.Render("other", nil); !errors.Is(err, ErrTemplateNotFound) {
		t.Errorf("Render(other) err = %v, want ErrTemplateNotFound", err)
	}
}

func TestRenderErrors(t *testing.T) {
	for _, hotReload := range []bool{false, true} {
		r := newRenderer(t, testFS(), hotReload)
		if _, err := r.Render("nope", nil); !errors.Is(err, ErrTemplateNotFound) {
			t.Errorf("hotReload=%v: unknown key err = %v, want ErrTemplateNotFound", hotReload, err)
		}
		if _, err := r.Render("home", struct{}{}); !errors.Is(err, ErrExecuteTemplate) {
			t.Errorf("hotReload=%v: missing field err = %v, want ErrExecuteTemplate", hotReload, err)
		}
	}
}

func TestHotReloadErrors(t *testing.T) {
	fsys := testFS()
	r := newRenderer(t, fsys, true)

	fsys["templates/layout.html"] = &fstest.MapFile{Data: []byte(`{{define "other"}}ok{{end}}`)}
	if _, err := r.Render("home", page{"x"}); !errors.Is(err, ErrParseTemplate) {
		t.Errorf("layout removed: err = %v, want ErrParseTemplate", err)
	}
	fsys["templates/layout.html"] = &fstest.MapFile{Data: []byte(`{{define "layout"}}{{.Broken{{end}}`)}
	if _, err := r.Render("home", page{"x"}); !errors.Is(err, ErrParseTemplate) {
		t.Errorf("broken template: err = %v, want ErrParseTemplate", err)
	}
}

func TestWriteViewWritesNothingOnRenderError(t *testing.T) {
	r := newRenderer(t, testFS(), false)
	for _, key := range []string{"nope", "home"} {
		rec := httptest.NewRecorder()
		if err := r.WriteView(rec, http.StatusOK, key, struct{}{}); err == nil {
			t.Fatalf("WriteView(%q) returned nil error", key)
		}
		if rec.Body.Len() != 0 || len(rec.Header()) != 0 || rec.Flushed {
			t.Errorf("WriteView(%q) wrote to the response on error", key)
		}
	}
}

func TestWriteViewStatusCodes(t *testing.T) {
	r := newRenderer(t, testFS(), false)
	for _, code := range []int{-1, 0, 99, 100, 103, 199, 600, 1000} {
		rec := httptest.NewRecorder()
		err := r.WriteView(rec, code, "home", page{"x"})
		if !errors.Is(err, ErrInvalidStatusCode) {
			t.Errorf("WriteView(%d) err = %v, want ErrInvalidStatusCode", code, err)
		}
		if rec.Body.Len() != 0 || len(rec.Header()) != 0 {
			t.Errorf("WriteView(%d) wrote to the response", code)
		}
	}
	for _, code := range []int{200, 404, 500, 599} {
		rec := httptest.NewRecorder()
		if err := r.WriteView(rec, code, "home", page{"x"}); err != nil || rec.Code != code {
			t.Errorf("WriteView(%d) = %v, status %d", code, err, rec.Code)
		}
	}
}

type errResponseWriter struct {
	header http.Header
	err    error
}

func (e *errResponseWriter) Header() http.Header {
	if e.header == nil {
		e.header = http.Header{}
	}
	return e.header
}
func (e *errResponseWriter) WriteHeader(int)           {}
func (e *errResponseWriter) Write([]byte) (int, error) { return 0, e.err }

func TestWriteViewWriteErrors(t *testing.T) {
	r := newRenderer(t, testFS(), false)
	if err := r.WriteView(&errResponseWriter{err: errors.New("broken pipe")}, http.StatusOK, "home", page{"x"}); !errors.Is(err, ErrWriteResponse) {
		t.Errorf("write failure err = %v, want ErrWriteResponse", err)
	}
	// HEAD / 204 / 304 responses returning http.ErrBodyNotAllowed succeed.
	if err := r.WriteView(&errResponseWriter{err: http.ErrBodyNotAllowed}, http.StatusNoContent, "home", page{"x"}); err != nil {
		t.Errorf("ErrBodyNotAllowed err = %v, want nil", err)
	}
}

func TestUninitializedRenderer(t *testing.T) {
	for _, tc := range []struct {
		name string
		r    *Renderer
	}{
		{"nil", nil},
		{"zero value", &Renderer{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.r.Render("home", nil); !errors.Is(err, ErrUninitialized) {
				t.Errorf("Render() error = %v, want ErrUninitialized", err)
			}
			rec := httptest.NewRecorder()
			if err := tc.r.WriteView(rec, http.StatusOK, "home", nil); !errors.Is(err, ErrUninitialized) {
				t.Errorf("WriteView() error = %v, want ErrUninitialized", err)
			}
			if rec.Body.Len() != 0 || len(rec.Header()) != 0 {
				t.Error("WriteView() on an uninitialized Renderer wrote to the response")
			}
		})
	}
}

func TestWriteViewRejectsNilResponseWriter(t *testing.T) {
	r := newRenderer(t, testFS(), false)
	if err := r.WriteView(nil, http.StatusOK, "home", nil); !errors.Is(err, ErrNilResponseWriter) {
		t.Errorf("WriteView(nil, ...) error = %v, want ErrNilResponseWriter", err)
	}
}

func TestConcurrentRenderAndWriteView(t *testing.T) {
	for _, hotReload := range []bool{false, true} {
		r := newRenderer(t, testFS(), hotReload)
		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				for range 10 {
					out, err := r.Render("home", page{"ok"})
					if err != nil || string(out) != "<html><h1>ok</h1></html>" {
						t.Errorf("Render = (%q, %v)", out, err)
					}
					rec := httptest.NewRecorder()
					if err := r.WriteView(rec, http.StatusOK, "home", page{"ok"}); err != nil || rec.Body.String() != "<html><h1>ok</h1></html>" {
						t.Errorf("WriteView = (%q, %v)", rec.Body.String(), err)
					}
				}
			})
		}
		wg.Wait()
	}
}
