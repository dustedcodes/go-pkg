// Package htmlview provides HTML template rendering helpers for net/http handlers.
package htmlview

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
)

var (
	// ErrTemplateNotFound indicates that no template is registered under the requested key.
	ErrTemplateNotFound = errors.New("htmlview: template not found")
	// ErrWriteResponse indicates that rendering succeeded and headers were committed,
	// but writing the rendered HTML body to the http.ResponseWriter failed.
	// Callers should NOT write an HTTP error response when errors.Is(err, ErrWriteResponse).
	ErrWriteResponse = errors.New("htmlview: failed writing rendered response")
)

// Options configures a Writer created with New.
type Options struct {
	// FS is an optional fs.FS (such as embed.FS) to load templates from.
	// When nil, templates are loaded from disk via TemplateFiles paths.
	FS fs.FS
	// HotReload re-parses templates on every Render/WriteView call when true.
	// Leave false in production and with immutable fs.FS implementations such as embed.FS.
	HotReload bool
	// LayoutName is the defined template name executed by Render/WriteView (required).
	LayoutName string
	// Funcs is an optional template.FuncMap registered on every parsed template.
	Funcs template.FuncMap
	// TemplateFiles maps view keys to the list of template files composing each view.
	TemplateFiles map[string][]string
}

// Writer renders named HTML templates using a shared layout.
type Writer struct {
	fsys          fs.FS
	hotReload     bool
	layoutName    string
	funcs         template.FuncMap
	templateFiles map[string][]string
	templates     map[string]*template.Template
}

func (hw *Writer) parseTemplate(files []string) (*template.Template, error) {
	if len(files) == 0 {
		return nil, errors.New("htmlview: template file list must not be empty")
	}
	baseName := filepath.Base(files[0])
	t := template.New(baseName)
	if len(hw.funcs) > 0 {
		t = t.Funcs(hw.funcs)
	}
	if hw.fsys != nil {
		return t.ParseFS(hw.fsys, files...)
	}
	return t.ParseFiles(files...)
}

// Render executes the template registered under key with model into memory and returns
// the rendered HTML bytes without writing to any http.ResponseWriter.
func (hw *Writer) Render(key string, model any) ([]byte, error) {
	var t *template.Template
	var err error

	// In production use pre-parsed templates; in development reload from the source.
	if hw.hotReload {
		files, ok := hw.templateFiles[key]
		if !ok || len(files) == 0 {
			return nil, fmt.Errorf("%w: %q", ErrTemplateNotFound, key)
		}
		t, err = hw.parseTemplate(files)
		if err != nil {
			return nil, fmt.Errorf("error parsing template with key %q: %w", key, err)
		}
	} else {
		var ok bool
		t, ok = hw.templates[key]
		if !ok || t == nil {
			return nil, fmt.Errorf("%w: %q", ErrTemplateNotFound, key)
		}
	}

	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, hw.layoutName, model); err != nil {
		return nil, fmt.Errorf("error executing template with key %q: %w", key, err)
	}
	return buf.Bytes(), nil
}

// WriteView renders the template registered under key with model into an in-memory buffer
// before writing the HTTP status code and HTML body to w.
//
// If rendering fails, nothing is written to w and callers may safely write an error response.
// If writing to w fails after headers are committed, the returned error wraps ErrWriteResponse.
func (hw *Writer) WriteView(
	w http.ResponseWriter,
	statusCode int,
	key string,
	model any,
) error {
	rendered, err := hw.Render(key, model)
	if err != nil {
		return err
	}

	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	w.WriteHeader(statusCode)
	if _, err := w.Write(rendered); err != nil {
		return fmt.Errorf("%w for template %q: %w", ErrWriteResponse, key, err)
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

// New creates a new Writer from opts, validating LayoutName and pre-parsing all configured
// templates. Unlike NewWriter and NewWriterFS, New returns errors instead of panicking.
func New(opts Options) (*Writer, error) {
	if opts.LayoutName == "" {
		return nil, errors.New("htmlview: LayoutName must not be empty")
	}

	hw := &Writer{
		fsys:          opts.FS,
		hotReload:     opts.HotReload,
		layoutName:    opts.LayoutName,
		funcs:         maps.Clone(opts.Funcs),
		templateFiles: cloneTemplateFiles(opts.TemplateFiles),
		templates:     make(map[string]*template.Template, len(opts.TemplateFiles)),
	}

	for key, files := range hw.templateFiles {
		t, err := hw.parseTemplate(files)
		if err != nil {
			return nil, fmt.Errorf("htmlview: failed parsing template %q: %w", key, err)
		}
		if t.Lookup(hw.layoutName) == nil {
			return nil, fmt.Errorf("htmlview: template %q does not define layout %q", key, hw.layoutName)
		}
		hw.templates[key] = t
	}

	return hw, nil
}

// NewWriter creates a new Writer, pre-parsing all configured templates from disk.
// It panics if any template fails to parse. Prefer New for error returns and template.FuncMap support.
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
// Prefer New for error returns and template.FuncMap support.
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
