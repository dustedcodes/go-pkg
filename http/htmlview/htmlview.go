// Package htmlview provides HTML template rendering helpers for net/http handlers.
package htmlview

import (
	"bytes"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"slices"
)

// Writer renders named HTML templates using a shared layout.
type Writer struct {
	fsys          fs.FS
	hotReload     bool
	layoutName    string
	templateFiles map[string][]string
	templates     map[string]*template.Template
}

// WriteView renders the template registered under key with model into an in-memory buffer
// before writing the HTTP status code and HTML body to w.
func (hw *Writer) WriteView(
	w http.ResponseWriter,
	statusCode int,
	key string,
	model any,
) error {
	var t *template.Template
	var err error

	// In production use pre-parsed templates; in development reload from the source.
	if hw.hotReload {
		files, ok := hw.templateFiles[key]
		if !ok || len(files) == 0 {
			return fmt.Errorf("template with key %q not found", key)
		}
		if hw.fsys != nil {
			t, err = template.ParseFS(hw.fsys, files...)
		} else {
			t, err = template.ParseFiles(files...)
		}
		if err != nil {
			return fmt.Errorf("error parsing template with key %q: %w", key, err)
		}
	} else {
		var ok bool
		t, ok = hw.templates[key]
		if !ok || t == nil {
			return fmt.Errorf("template with key %q not found", key)
		}
	}

	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, hw.layoutName, model); err != nil {
		return fmt.Errorf("error executing template with key %q: %w", key, err)
	}

	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	w.WriteHeader(statusCode)
	if _, err := buf.WriteTo(w); err != nil {
		return fmt.Errorf("error writing rendered template %q: %w", key, err)
	}
	return nil
}

func cloneTemplateFiles(templateFiles map[string][]string) map[string][]string {
	cloned := make(map[string][]string, len(templateFiles))
	for key, files := range templateFiles {
		cloned[key] = slices.Clone(files)
	}
	return cloned
}

// NewWriter creates a new Writer, pre-parsing all configured templates from disk.
// It panics if any template fails to parse.
func NewWriter(
	hotReload bool,
	layoutName string,
	templateFiles map[string][]string,
) *Writer {
	cloned := cloneTemplateFiles(templateFiles)
	templates := make(map[string]*template.Template, len(cloned))
	for key, files := range cloned {
		templates[key] = template.Must(template.ParseFiles(files...))
	}

	return &Writer{
		hotReload:     hotReload,
		layoutName:    layoutName,
		templateFiles: cloned,
		templates:     templates,
	}
}

// NewWriterFS creates a new Writer backed by an fs.FS (such as embed.FS),
// pre-parsing all configured templates. It panics if fsys is nil or any template fails to parse.
func NewWriterFS(
	fsys fs.FS,
	hotReload bool,
	layoutName string,
	templateFiles map[string][]string,
) *Writer {
	if fsys == nil {
		panic("htmlview: fsys must not be nil")
	}
	cloned := cloneTemplateFiles(templateFiles)
	templates := make(map[string]*template.Template, len(cloned))
	for key, files := range cloned {
		templates[key] = template.Must(template.ParseFS(fsys, files...))
	}

	return &Writer{
		fsys:          fsys,
		hotReload:     hotReload,
		layoutName:    layoutName,
		templateFiles: cloned,
		templates:     templates,
	}
}
