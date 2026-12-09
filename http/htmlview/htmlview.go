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
	"path"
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
	// ErrEmptyLayoutName indicates that Options.LayoutName was empty.
	ErrEmptyLayoutName = errors.New("htmlview: LayoutName must not be empty")
	// ErrEmptyTemplateFiles indicates that a view key was configured with no template files.
	ErrEmptyTemplateFiles = errors.New("htmlview: template file list must not be empty")
	// ErrParseTemplate indicates that the template files for a view could not be parsed.
	ErrParseTemplate = errors.New("htmlview: failed parsing template")
	// ErrLayoutNotDefined indicates that a view's templates do not define Options.LayoutName.
	ErrLayoutNotDefined = errors.New("htmlview: template does not define layout")
	// ErrExecuteTemplate indicates that executing a parsed template with the model failed.
	ErrExecuteTemplate = errors.New("htmlview: failed executing template")
	// ErrUninitialized indicates that a nil or zero-value Writer was used without calling New.
	ErrUninitialized = errors.New("htmlview: writer is not initialized")
	// ErrNilResponseWriter indicates that a nil http.ResponseWriter was passed to WriteView.
	ErrNilResponseWriter = errors.New("htmlview: response writer must not be nil")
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

func (wr *Writer) parseTemplate(files []string) (*template.Template, error) {
	if len(files) == 0 {
		return nil, ErrEmptyTemplateFiles
	}
	baseName := filepath.Base(files[0])
	if wr.fsys != nil {
		baseName = path.Base(files[0])
	}
	t := template.New(baseName)
	if len(wr.funcs) > 0 {
		t = t.Funcs(wr.funcs)
	}
	if wr.fsys != nil {
		return t.ParseFS(wr.fsys, files...)
	}
	return t.ParseFiles(files...)
}

func (wr *Writer) isReady() bool {
	return wr != nil && wr.layoutName != ""
}

// Render executes the template registered under key with model into memory and returns
// the rendered HTML bytes without writing to any http.ResponseWriter. Returned errors wrap
// ErrUninitialized (nil or zero-value receiver), ErrTemplateNotFound,
// ErrParseTemplate / ErrLayoutNotDefined (HotReload only), or ErrExecuteTemplate.
func (wr *Writer) Render(key string, model any) ([]byte, error) {
	if !wr.isReady() {
		return nil, ErrUninitialized
	}
	var t *template.Template
	var err error

	// In production use pre-parsed templates; in development reload from the source.
	if wr.hotReload {
		files, ok := wr.templateFiles[key]
		if !ok || len(files) == 0 {
			return nil, fmt.Errorf("%w: %q", ErrTemplateNotFound, key)
		}
		t, err = wr.parseTemplate(files)
		if err != nil {
			return nil, fmt.Errorf("%w %q: %w", ErrParseTemplate, key, err)
		}
		if t.Lookup(wr.layoutName) == nil {
			return nil, fmt.Errorf("%w: template %q does not define %q", ErrLayoutNotDefined, key, wr.layoutName)
		}
	} else {
		var ok bool
		t, ok = wr.templates[key]
		if !ok || t == nil {
			return nil, fmt.Errorf("%w: %q", ErrTemplateNotFound, key)
		}
	}

	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, wr.layoutName, model); err != nil {
		return nil, fmt.Errorf("%w %q: %w", ErrExecuteTemplate, key, err)
	}
	return buf.Bytes(), nil
}

// WriteView renders the template registered under key with model into an in-memory buffer
// before writing the HTTP status code and HTML body to w. If Content-Type is not already set
// on w, it defaults to "text/html; charset=utf-8".
//
// If rendering fails, nothing is written to w and callers may safely write an error response.
// If writing to w fails after headers are committed (excluding http.ErrBodyNotAllowed for
// HEAD/204/304 responses), the returned error wraps ErrWriteResponse. A nil or zero-value receiver
// returns ErrUninitialized without writing to w; a nil w returns ErrNilResponseWriter.
func (wr *Writer) WriteView(
	w http.ResponseWriter,
	statusCode int,
	key string,
	model any,
) error {
	if !wr.isReady() {
		return ErrUninitialized
	}
	if w == nil {
		return ErrNilResponseWriter
	}
	rendered, err := wr.Render(key, model)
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

func cloneTemplateFiles(templateFiles map[string][]string) map[string][]string {
	cloned := make(map[string][]string, len(templateFiles))
	for key, files := range templateFiles {
		cloned[key] = slices.Clone(files)
	}
	return cloned
}

// New creates a new Writer from opts, validating LayoutName and pre-parsing all configured
// templates. It returns an error instead of panicking on invalid templates or layouts,
// wrapping ErrEmptyLayoutName, ErrEmptyTemplateFiles, ErrParseTemplate, or ErrLayoutNotDefined.
func New(opts Options) (*Writer, error) {
	if opts.LayoutName == "" {
		return nil, ErrEmptyLayoutName
	}

	wr := &Writer{
		fsys:          opts.FS,
		hotReload:     opts.HotReload,
		layoutName:    opts.LayoutName,
		funcs:         maps.Clone(opts.Funcs),
		templateFiles: cloneTemplateFiles(opts.TemplateFiles),
		templates:     make(map[string]*template.Template, len(opts.TemplateFiles)),
	}

	for key, files := range wr.templateFiles {
		t, err := wr.parseTemplate(files)
		if err != nil {
			if errors.Is(err, ErrEmptyTemplateFiles) {
				return nil, fmt.Errorf("%w (key %q)", ErrEmptyTemplateFiles, key)
			}
			return nil, fmt.Errorf("%w %q: %w", ErrParseTemplate, key, err)
		}
		if t.Lookup(wr.layoutName) == nil {
			return nil, fmt.Errorf("%w: template %q does not define %q", ErrLayoutNotDefined, key, wr.layoutName)
		}
		wr.templates[key] = t
	}

	return wr, nil
}
