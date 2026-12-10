// Package htmlview renders html/template views inside a shared layout for
// net/http handlers. Views are rendered into memory before anything is
// written, so a failed render never produces a half-written response.
package htmlview

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"maps"
	"net/http"
	"path"
	"slices"
)

var (
	// ErrInvalidOptions indicates that the Options passed to New are invalid
	// (nil FS, empty LayoutName, or a view without template files). The
	// message names the problem.
	ErrInvalidOptions = errors.New("htmlview: invalid options")
	// ErrParseTemplate indicates that a view's template files could not be read
	// or parsed, or do not define Options.LayoutName. It is returned by New, and
	// by Render/WriteView when HotReload re-parses the files.
	ErrParseTemplate = errors.New("htmlview: failed parsing template")
	// ErrTemplateNotFound indicates that no view is registered under the requested key.
	ErrTemplateNotFound = errors.New("htmlview: template not found")
	// ErrExecuteTemplate indicates that executing a view with the model failed.
	ErrExecuteTemplate = errors.New("htmlview: failed executing template")
	// ErrInvalidStatusCode indicates that WriteView was given a status code
	// outside 200-599. Nothing is written to the response.
	ErrInvalidStatusCode = errors.New("htmlview: status code must be between 200 and 599")
	// ErrWriteResponse indicates that rendering succeeded and headers were committed,
	// but writing the rendered HTML body to the http.ResponseWriter failed.
	// Callers should NOT write an HTTP error response when errors.Is(err, ErrWriteResponse).
	ErrWriteResponse = errors.New("htmlview: failed writing rendered response")
	// ErrUninitialized indicates that a nil or zero-value Renderer was used without calling New.
	ErrUninitialized = errors.New("htmlview: renderer is not initialized")
	// ErrNilResponseWriter indicates that a nil http.ResponseWriter was passed to WriteView.
	ErrNilResponseWriter = errors.New("htmlview: response writer must not be nil")
)

// Options configures a Renderer created with New.
type Options struct {
	// FS holds the template files (required). Use an embed.FS for production
	// builds, or os.OpenRoot(dir) and its FS method to read from disk without
	// escaping dir.
	FS fs.FS
	// HotReload re-parses templates on every Render/WriteView call when true.
	// Use it for local development with an on-disk FS; leave it false in
	// production and with immutable file systems such as embed.FS.
	HotReload bool
	// LayoutName is the defined template name executed by Render/WriteView (required).
	LayoutName string
	// Funcs is an optional template.FuncMap registered on every parsed template.
	// Functions returning template.HTML (or other safe types) bypass escaping.
	Funcs template.FuncMap
	// TemplateFiles maps view keys to the slash-separated FS paths of the
	// template files composing each view.
	TemplateFiles map[string][]string
}

// Renderer renders named HTML views using a shared layout. It is safe for
// concurrent use and immutable after New.
type Renderer struct {
	fsys          fs.FS
	hotReload     bool
	layoutName    string
	funcs         template.FuncMap
	templateFiles map[string][]string
	templates     map[string]*template.Template
}

// New creates a Renderer from opts, validating them and pre-parsing all
// configured views so broken templates fail at startup. Errors wrap
// ErrInvalidOptions or ErrParseTemplate.
func New(opts Options) (*Renderer, error) {
	switch {
	case opts.FS == nil:
		return nil, fmt.Errorf("%w: FS must not be nil", ErrInvalidOptions)
	case opts.LayoutName == "":
		return nil, fmt.Errorf("%w: LayoutName must not be empty", ErrInvalidOptions)
	}

	r := &Renderer{
		fsys:          opts.FS,
		hotReload:     opts.HotReload,
		layoutName:    opts.LayoutName,
		funcs:         maps.Clone(opts.Funcs),
		templateFiles: make(map[string][]string, len(opts.TemplateFiles)),
		templates:     make(map[string]*template.Template, len(opts.TemplateFiles)),
	}
	for key, files := range opts.TemplateFiles {
		if len(files) == 0 {
			return nil, fmt.Errorf("%w: view %q has no template files", ErrInvalidOptions, key)
		}
		r.templateFiles[key] = slices.Clone(files)
	}
	for key, files := range r.templateFiles {
		t, err := r.load(key, files)
		if err != nil {
			return nil, err
		}
		r.templates[key] = t
	}
	return r, nil
}

// load parses the files of one view and checks that they define the layout.
func (r *Renderer) load(key string, files []string) (*template.Template, error) {
	t := template.New(path.Base(files[0]))
	if len(r.funcs) > 0 {
		t = t.Funcs(r.funcs)
	}
	t, err := t.ParseFS(r.fsys, files...)
	if err != nil {
		return nil, fmt.Errorf("%w %q: %w", ErrParseTemplate, key, err)
	}
	if t.Lookup(r.layoutName) == nil {
		return nil, fmt.Errorf("%w %q: layout %q is not defined", ErrParseTemplate, key, r.layoutName)
	}
	return t, nil
}

// lookup returns the parsed view for key, re-parsing it when HotReload is on.
func (r *Renderer) lookup(key string) (*template.Template, error) {
	if r.hotReload {
		files, ok := r.templateFiles[key]
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrTemplateNotFound, key)
		}
		return r.load(key, files)
	}
	t, ok := r.templates[key]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrTemplateNotFound, key)
	}
	return t, nil
}

func (r *Renderer) isReady() bool {
	return r != nil && r.fsys != nil && r.layoutName != ""
}

// Render executes the view registered under key with model and returns the
// rendered HTML, without writing to any http.ResponseWriter (e.g. for emails).
// Returned errors wrap ErrUninitialized (nil or zero-value receiver),
// ErrTemplateNotFound, ErrParseTemplate (HotReload only) or ErrExecuteTemplate.
func (r *Renderer) Render(key string, model any) ([]byte, error) {
	if !r.isReady() {
		return nil, ErrUninitialized
	}
	t, err := r.lookup(key)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, r.layoutName, model); err != nil {
		return nil, fmt.Errorf("%w %q: %w", ErrExecuteTemplate, key, err)
	}
	return buf.Bytes(), nil
}

// WriteView renders the view registered under key with model into memory and
// only then writes statusCode and the HTML body to w. If Content-Type is not
// already set on w, it defaults to "text/html; charset=utf-8".
//
// If rendering fails, or statusCode is outside 200-599 (ErrInvalidStatusCode),
// nothing is written to w and callers may safely write an error response.
// If writing to w fails after headers are committed (excluding
// http.ErrBodyNotAllowed for HEAD/204/304 responses), the returned error wraps
// ErrWriteResponse. A nil or zero-value receiver returns ErrUninitialized and a
// nil w returns ErrNilResponseWriter, both without writing anything.
func (r *Renderer) WriteView(w http.ResponseWriter, statusCode int, key string, model any) error {
	switch {
	case !r.isReady():
		return ErrUninitialized
	case w == nil:
		return ErrNilResponseWriter
	case statusCode < 200 || statusCode > 599:
		return fmt.Errorf("%w: got %d", ErrInvalidStatusCode, statusCode)
	}
	rendered, err := r.Render(key, model)
	if err != nil {
		return err
	}

	if w.Header().Get("Content-Type") == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	w.WriteHeader(statusCode)
	if _, err := w.Write(rendered); err != nil && !errors.Is(err, http.ErrBodyNotAllowed) {
		return fmt.Errorf("%w for template %q: %w", ErrWriteResponse, key, err)
	}
	return nil
}
