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

func TestWriter_WriteView(t *testing.T) {
	dir := t.TempDir()
	layoutPath := filepath.Join(dir, "layout.html")
	pagePath := filepath.Join(dir, "page.html")

	if err := os.WriteFile(layoutPath, []byte(`{{define "layout"}}<html>{{template "body" .}}</html>{{end}}`), 0o600); err != nil {
		t.Fatalf("write layout: %v", err)
	}
	if err := os.WriteFile(pagePath, []byte(`{{define "body"}}<h1>{{.Title}}</h1>{{end}}`), 0o600); err != nil {
		t.Fatalf("write page: %v", err)
	}

	w, err := New(Options{
		LayoutName: "layout",
		TemplateFiles: map[string][]string{
			"home": {layoutPath, pagePath},
		},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	rec := httptest.NewRecorder()
	if err = w.WriteView(rec, http.StatusOK, "home", struct{ Title string }{Title: "Hello"}); err != nil {
		t.Fatalf("WriteView failed: %v", err)
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("Content-Type = %q, want text/html", ct)
	}
	if rec.Body.String() != "<html><h1>Hello</h1></html>" {
		t.Errorf("body = %q", rec.Body.String())
	}

	// Missing template key returns an error without panicking.
	rec2 := httptest.NewRecorder()
	if err = w.WriteView(rec2, http.StatusOK, "nonexistent", nil); err == nil {
		t.Fatal("expected error for unknown template key")
	}

	// Template execution error must not write status/body prematurely.
	rec3 := httptest.NewRecorder()
	if err = w.WriteView(rec3, http.StatusOK, "home", struct{}{}); err == nil {
		t.Fatal("expected error for missing field in model")
	}
	if rec3.Flushed || rec3.Body.Len() != 0 {
		t.Error("expected no body written on template execution failure")
	}
}

func TestWriter_WriteViewFS(t *testing.T) {
	fsys := fstest.MapFS{
		"templates/layout.html": &fstest.MapFile{
			Data: []byte(`{{define "layout"}}<html>{{template "body" .}}</html>{{end}}`),
		},
		"templates/page.html": &fstest.MapFile{
			Data: []byte(`{{define "body"}}<h1>{{.Title}}</h1>{{end}}`),
		},
	}

	for _, hotReload := range []bool{false, true} {
		w, err := New(Options{
			FS:         fsys,
			HotReload:  hotReload,
			LayoutName: "layout",
			TemplateFiles: map[string][]string{
				"home": {"templates/layout.html", "templates/page.html"},
			},
		})
		if err != nil {
			t.Fatalf("New(hotReload=%v) failed: %v", hotReload, err)
		}

		rec := httptest.NewRecorder()
		if err = w.WriteView(rec, http.StatusOK, "home", struct{ Title string }{Title: "Embedded"}); err != nil {
			t.Fatalf("WriteViewFS(hotReload=%v) failed: %v", hotReload, err)
		}
		if rec.Code != http.StatusOK {
			t.Errorf("status = %d, want 200", rec.Code)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
			t.Errorf("Content-Type = %q, want text/html; charset=utf-8", ct)
		}
		if rec.Body.String() != "<html><h1>Embedded</h1></html>" {
			t.Errorf("body = %q", rec.Body.String())
		}
	}
}

type errResponseWriter struct {
	header http.Header
	code   int
	err    error
}

func (e *errResponseWriter) Header() http.Header {
	if e.header == nil {
		e.header = http.Header{}
	}
	return e.header
}
func (e *errResponseWriter) WriteHeader(code int) { e.code = code }
func (e *errResponseWriter) Write([]byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	return 0, errors.New("broken pipe")
}

func TestNew_WithFuncsRenderAndSentinelErrors(t *testing.T) {
	fsys := fstest.MapFS{
		"layout.html": &fstest.MapFile{Data: []byte(`{{define "layout"}}<p>{{upper .}}</p>{{end}}`)},
	}

	if _, err := New(Options{FS: fsys}); err == nil {
		t.Fatal("expected error for empty LayoutName")
	}
	if _, err := New(Options{
		FS:            fsys,
		LayoutName:    "missing_layout",
		Funcs:         template.FuncMap{"upper": strings.ToUpper},
		TemplateFiles: map[string][]string{"home": {"layout.html"}},
	}); err == nil {
		t.Fatal("expected error for missing layout definition")
	}

	w, err := New(Options{
		FS:            fsys,
		LayoutName:    "layout",
		Funcs:         template.FuncMap{"upper": strings.ToUpper},
		TemplateFiles: map[string][]string{"home": {"layout.html"}},
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	out, err := w.Render("home", "hello")
	if err != nil || string(out) != "<p>HELLO</p>" {
		t.Fatalf("Render = (%q, %v), want <p>HELLO</p>", string(out), err)
	}
	if _, err := w.Render("nope", nil); !errors.Is(err, ErrTemplateNotFound) {
		t.Fatalf("missing key err = %v, want ErrTemplateNotFound", err)
	}

	ew := &errResponseWriter{}
	if err := w.WriteView(ew, http.StatusOK, "home", "hello"); !errors.Is(err, ErrWriteResponse) {
		t.Fatalf("WriteView write failure err = %v, want ErrWriteResponse", err)
	}

	// HEAD / 204 / 304 responses returning http.ErrBodyNotAllowed must succeed without error.
	headWriter := &errResponseWriter{err: http.ErrBodyNotAllowed}
	if err := w.WriteView(headWriter, http.StatusNoContent, "home", "hello"); err != nil {
		t.Fatalf("WriteView with ErrBodyNotAllowed returned %v, want nil", err)
	}
}

func TestWriter_ConcurrentRenderAndWriteView(t *testing.T) {
	fsys := fstest.MapFS{
		"layout.html": &fstest.MapFile{Data: []byte(`{{define "layout"}}<p>{{.}}</p>{{end}}`)},
	}
	for _, hotReload := range []bool{false, true} {
		wr, err := New(Options{
			FS:            fsys,
			HotReload:     hotReload,
			LayoutName:    "layout",
			TemplateFiles: map[string][]string{"home": {"layout.html"}},
		})
		if err != nil {
			t.Fatalf("New(hotReload=%v): %v", hotReload, err)
		}

		var wg sync.WaitGroup
		for range 16 {
			wg.Go(func() {
				for range 10 {
					out, rErr := wr.Render("home", "ok")
					if rErr != nil || string(out) != "<p>ok</p>" {
						t.Errorf("Render = (%q, %v)", string(out), rErr)
					}
					rec := httptest.NewRecorder()
					if wErr := wr.WriteView(rec, http.StatusOK, "home", "ok"); wErr != nil || rec.Body.String() != "<p>ok</p>" {
						t.Errorf("WriteView = (%q, %v)", rec.Body.String(), wErr)
					}
				}
			})
		}
		wg.Wait()
	}
}
