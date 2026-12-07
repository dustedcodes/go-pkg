// Package htmlview provides HTML template rendering helpers for net/http handlers.
package htmlview

import (
	"bytes"
	"fmt"
	"html/template"
	"net/http"
)

// Writer renders named HTML templates using a shared layout.
type Writer struct {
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

	// In production use pre-parsed templates; in development reload from disk.
	if hw.hotReload {
		files, ok := hw.templateFiles[key]
		if !ok || len(files) == 0 {
			return fmt.Errorf("template with key %q not found", key)
		}
		t, err = template.ParseFiles(files...)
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

// NewWriter creates a new Writer, pre-parsing all configured templates.
// It panics if any template fails to parse.
func NewWriter(
	hotReload bool,
	layoutName string,
	templateFiles map[string][]string,
) *Writer {
	templates := make(map[string]*template.Template, len(templateFiles))
	for key, files := range templateFiles {
		templates[key] = template.Must(template.ParseFiles(files...))
	}

	return &Writer{
		hotReload:     hotReload,
		layoutName:    layoutName,
		templateFiles: templateFiles,
		templates:     templates,
	}
}
