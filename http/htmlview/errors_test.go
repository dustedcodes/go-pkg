package htmlview

import (
	"errors"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

func TestNilAndZeroWriterReturnsErrUninitialized(t *testing.T) {
	for _, tc := range []struct {
		name string
		wr   *Writer
	}{
		{"nil writer", nil},
		{"zero-value writer", &Writer{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.wr.Render("home", nil); !errors.Is(err, ErrUninitialized) {
				t.Errorf("Render() error = %v, want ErrUninitialized", err)
			}
			rec := httptest.NewRecorder()
			if err := tc.wr.WriteView(rec, 200, "home", nil); !errors.Is(err, ErrUninitialized) {
				t.Errorf("WriteView() error = %v, want ErrUninitialized", err)
			}
			if rec.Body.Len() != 0 || len(rec.Header()) != 0 {
				t.Error("WriteView() on uninitialized Writer wrote to the response")
			}
		})
	}
}

func TestWriteViewRejectsNilResponseWriter(t *testing.T) {
	fsys := fstest.MapFS{
		"layout.html": {Data: []byte(`{{define "layout"}}ok{{end}}`)},
	}
	wr, err := New(Options{
		FS:            fsys,
		LayoutName:    "layout",
		TemplateFiles: map[string][]string{"home": {"layout.html"}},
	})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := wr.WriteView(nil, 200, "home", nil); !errors.Is(err, ErrNilResponseWriter) {
		t.Errorf("WriteView(nil, ...) error = %v, want ErrNilResponseWriter", err)
	}
}

func TestNewSentinelErrors(t *testing.T) {
	fsys := fstest.MapFS{
		"layout.html":   {Data: []byte(`{{define "layout"}}<p>{{template "body" .}}</p>{{end}}`)},
		"body.html":     {Data: []byte(`{{define "body"}}ok{{end}}`)},
		"bad.html":      {Data: []byte(`{{define "body"}}{{.Unclosed{{end}}`)},
		"nolayout.html": {Data: []byte(`{{define "other"}}x{{end}}`)},
	}
	tests := []struct {
		name string
		opts Options
		want error
	}{
		{"empty layout name", Options{FS: fsys}, ErrEmptyLayoutName},
		{"empty file list", Options{FS: fsys, LayoutName: "layout", TemplateFiles: map[string][]string{"home": {}}}, ErrEmptyTemplateFiles},
		{"parse failure", Options{FS: fsys, LayoutName: "layout", TemplateFiles: map[string][]string{"home": {"layout.html", "bad.html"}}}, ErrParseTemplate},
		{"missing file", Options{FS: fsys, LayoutName: "layout", TemplateFiles: map[string][]string{"home": {"missing.html"}}}, ErrParseTemplate},
		{"layout not defined", Options{FS: fsys, LayoutName: "layout", TemplateFiles: map[string][]string{"home": {"nolayout.html"}}}, ErrLayoutNotDefined},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(tt.opts); !errors.Is(err, tt.want) {
				t.Errorf("New() error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestRenderSentinelErrors(t *testing.T) {
	fsys := fstest.MapFS{
		"layout.html": {Data: []byte(`{{define "layout"}}{{call .F}}{{end}}`)},
	}
	wr, err := New(Options{FS: fsys, HotReload: true, LayoutName: "layout", TemplateFiles: map[string][]string{"home": {"layout.html"}}})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	// Executing with a model whose F is not callable fails at execution time.
	if _, err := wr.Render("home", map[string]any{"F": 1}); !errors.Is(err, ErrExecuteTemplate) {
		t.Errorf("Render() error = %v, want ErrExecuteTemplate", err)
	}

	// With HotReload, removing the layout definition surfaces as ErrLayoutNotDefined.
	fsys["layout.html"] = &fstest.MapFile{Data: []byte(`{{define "other"}}ok{{end}}`)}
	if _, err := wr.Render("home", nil); !errors.Is(err, ErrLayoutNotDefined) {
		t.Errorf("Render() error = %v, want ErrLayoutNotDefined", err)
	}

	// With HotReload, a template broken after New surfaces as ErrParseTemplate.
	fsys["layout.html"] = &fstest.MapFile{Data: []byte(`{{define "layout"}}{{.Broken{{end}}`)}
	if _, err := wr.Render("home", nil); !errors.Is(err, ErrParseTemplate) {
		t.Errorf("Render() error = %v, want ErrParseTemplate", err)
	}
}
