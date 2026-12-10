// Package assets provides HTTP middleware for bundling, minifying, cache-busting,
// and serving static web assets from an fs.FS.
//
// All .css files are bundled and minified into one stylesheet and all .js
// files into one script, each served at a content-hashed path such as
// "/<hash>.css" with an immutable Cache-Control header. Files with a known
// static extension (images, fonts, manifests, …) are served at their own
// path with a SHA-256 ETag. Hidden files and directories are skipped, except
// ".well-known".
package assets

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tdewolff/minify/v2"
	"github.com/tdewolff/minify/v2/css"
	"github.com/tdewolff/minify/v2/js"
)

var (
	// ErrNilFS indicates that a nil fs.FS was passed to New.
	ErrNilFS = errors.New("assets: fsys must not be nil")
	// ErrBuild indicates that walking, reading, or minifying the asset sources failed.
	ErrBuild = errors.New("assets: failed building assets")
)

const (
	// bundleCacheControl is sent with bundles outside DevMode: their path
	// changes whenever their content does, so they can be cached forever.
	bundleCacheControl = "public, max-age=31536000, immutable"
	// devCacheControl makes browsers revalidate every asset in DevMode.
	devCacheControl = "no-cache"

	cssContentType = "text/css; charset=utf-8"
	jsContentType  = "text/javascript; charset=utf-8"
)

// Bundle holds a minified, versioned virtual asset bundle (CSS or JS).
// Path is empty when no source files were bundled.
type Bundle struct {
	// Path is the URL path the bundle is served at, e.g. "/<sha256-prefix>.css"
	// ("/output.dev.css" or "/output.dev.js" in DevMode).
	Path string
	// Contents is the minified bundle body.
	Contents []byte
	// ETag is the quoted strong ETag derived from the SHA-256 of Contents.
	ETag string
}

type staticFile struct {
	name        string // slash-separated path inside the FS
	contentType string
	etag        string
}

// Options configures an assets Middleware created with New.
type Options struct {
	// CacheControl sets the Cache-Control header of static files (not bundles)
	// outside DevMode. Static files keep their names when their content
	// changes, so prefer a short max-age or "no-cache" over "immutable".
	// Bundles always get "public, max-age=31536000, immutable" outside DevMode.
	CacheControl string
	// DevMode rebuilds all assets on every request for a bundle or static file,
	// serves bundles at fixed "/output.dev.css" and "/output.dev.js" paths, and
	// sends "Cache-Control: no-cache". Use it with an on-disk FS during local
	// development; leave it off in production and with embed.FS.
	DevMode bool
	// Logger receives a summary of every build at Info level (Debug for DevMode
	// rebuilds) and per-file details at Debug level when non-nil.
	Logger *slog.Logger
	// ExtraMIMETypes registers additional file extensions (e.g., ".pdf": "application/pdf")
	// to be indexed and served as static files, or overrides built-in MIME mappings.
	// Extension keys are normalized to lowercase with a leading dot. ".css" and ".js"
	// are always bundled and minified and are ignored here.
	ExtraMIMETypes map[string]string
}

// Middleware serves bundled CSS/JS and static files from an fs.FS.
// Use CSSPath, JSPath, CSSBundle, and JSBundle for race-free concurrent access to bundle metadata.
type Middleware struct {
	mu    sync.RWMutex
	css   Bundle
	js    Bundle
	files map[string]staticFile

	fsys           fs.FS
	extraMIMETypes map[string]string
	cacheControl   string
	devMode        bool
	logger         *slog.Logger
}

// New builds the asset bundles and static file index from fsys. Use an
// embed.FS in production, or os.OpenRoot(dir) and its FS method to read from
// disk without escaping dir (keep the root open while the Middleware is in
// use). Returned errors wrap ErrNilFS or ErrBuild.
func New(fsys fs.FS, opts Options) (*Middleware, error) {
	if fsys == nil {
		return nil, ErrNilFS
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	m := &Middleware{
		fsys:           fsys,
		extraMIMETypes: normalizeExtraMIMETypes(opts.ExtraMIMETypes),
		cacheControl:   opts.CacheControl,
		devMode:        opts.DevMode,
		logger:         logger,
	}
	if err := m.build(context.Background(), slog.LevelInfo); err != nil {
		return nil, err
	}
	return m, nil
}

func normalizeExtraMIMETypes(extra map[string]string) map[string]string {
	if len(extra) == 0 {
		return nil
	}
	out := make(map[string]string, len(extra))
	for _, ext := range slices.Sorted(maps.Keys(extra)) {
		e := strings.ToLower(strings.TrimSpace(ext))
		v := strings.TrimSpace(extra[ext])
		if e == "" || v == "" {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		if e == ".css" || e == ".js" {
			continue
		}
		out[e] = v
	}
	return out
}

// CSSPath returns the current virtual URL path of the bundled CSS asset (or "" if none).
// Safe for concurrent use in DevMode. Returns "" when m is nil.
func (m *Middleware) CSSPath() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.css.Path
}

// JSPath returns the current virtual URL path of the bundled JS asset (or "" if none).
// Safe for concurrent use in DevMode. Returns "" when m is nil.
func (m *Middleware) JSPath() string {
	if m == nil {
		return ""
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.js.Path
}

// CSSBundle returns a race-free copy of the current CSS bundle (or an empty Bundle when m is nil).
func (m *Middleware) CSSBundle() Bundle {
	if m == nil {
		return Bundle{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneBundle(m.css)
}

// JSBundle returns a race-free copy of the current JS bundle (or an empty Bundle when m is nil).
func (m *Middleware) JSBundle() Bundle {
	if m == nil {
		return Bundle{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneBundle(m.js)
}

func cloneBundle(b Bundle) Bundle {
	b.Contents = bytes.Clone(b.Contents)
	return b
}

// Handler returns an HTTP middleware that serves bundled CSS/JS and indexed static assets,
// passing unmatched requests to next. When m is nil or was not created with New, every
// request is passed to next. If next is nil, http.NotFoundHandler() is used.
func (m *Middleware) Handler(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	if m == nil || m.fsys == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		urlPath := r.URL.Path
		if m.devMode && m.isAssetPath(urlPath) {
			if err := m.build(r.Context(), slog.LevelDebug); err != nil {
				m.logger.ErrorContext(r.Context(), "Failed to rebuild assets in dev mode", slog.Any("error", err))
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
		}

		m.mu.RLock()
		cssBundle, jsBundle := m.css, m.js
		file, isFile := m.files[urlPath]
		m.mu.RUnlock()

		switch {
		case cssBundle.Path != "" && urlPath == cssBundle.Path:
			m.serveBundle(w, r, cssBundle, cssContentType)
		case jsBundle.Path != "" && urlPath == jsBundle.Path:
			m.serveBundle(w, r, jsBundle, jsContentType)
		case isFile:
			m.serveFile(w, r, file)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// isAssetPath reports whether a request for urlPath could be served by the
// middleware: a bundle or a file with a static extension. In DevMode only
// these requests trigger a rebuild, so page requests never fail because of
// a broken asset.
func (m *Middleware) isAssetPath(urlPath string) bool {
	ext := strings.ToLower(path.Ext(urlPath))
	if ext == ".css" || ext == ".js" {
		return true
	}
	_, ok := m.contentType(ext)
	return ok
}

// allowMethod answers non-GET/HEAD requests with 405 and reports whether to continue.
func allowMethod(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
	return false
}

func (m *Middleware) serveBundle(w http.ResponseWriter, r *http.Request, b Bundle, contentType string) {
	if !allowMethod(w, r) {
		return
	}
	h := w.Header()
	if m.devMode {
		h.Set("Cache-Control", devCacheControl)
	} else {
		h.Set("Cache-Control", bundleCacheControl)
	}
	h.Set("ETag", b.ETag)
	h.Set("Content-Type", contentType)
	http.ServeContent(w, r, b.Path, time.Time{}, bytes.NewReader(b.Contents))
}

func (m *Middleware) serveFile(w http.ResponseWriter, r *http.Request, file staticFile) {
	if !allowMethod(w, r) {
		return
	}
	f, err := m.fsys.Open(file.name)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	defer func() {
		//nolint:errcheck,gosec // Closing a read-only asset file after serving.
		_ = f.Close()
	}()
	info, err := f.Stat()
	if err != nil || info.IsDir() {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	content, ok := f.(io.ReadSeeker)
	if !ok {
		data, err := io.ReadAll(f)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		content = bytes.NewReader(data)
	}

	h := w.Header()
	switch {
	case m.devMode:
		h.Set("Cache-Control", devCacheControl)
	case m.cacheControl != "":
		h.Set("Cache-Control", m.cacheControl)
	}
	h.Set("ETag", file.etag)
	h.Set("Content-Type", file.contentType)
	http.ServeContent(w, r, info.Name(), info.ModTime(), content)
}

func (m *Middleware) contentType(ext string) (string, bool) {
	if ct, ok := m.extraMIMETypes[ext]; ok {
		return ct, true
	}
	return staticContentType(ext)
}

func staticContentType(ext string) (string, bool) {
	switch ext {
	case ".svg":
		return "image/svg+xml", true
	case ".png":
		return "image/png", true
	case ".jpg", ".jpeg":
		return "image/jpeg", true
	case ".gif":
		return "image/gif", true
	case ".webp":
		return "image/webp", true
	case ".avif":
		return "image/avif", true
	case ".ico":
		return "image/x-icon", true
	case ".woff2":
		return "font/woff2", true
	case ".woff":
		return "font/woff", true
	case ".ttf":
		return "font/ttf", true
	case ".otf":
		return "font/otf", true
	case ".wasm":
		return "application/wasm", true
	case ".txt":
		return "text/plain; charset=utf-8", true
	case ".xml":
		return "application/xml; charset=utf-8", true
	case ".json", ".webmanifest":
		return "application/json; charset=utf-8", true
	default:
		return "", false
	}
}

// etag returns a quoted strong ETag from the first 16 bytes of a SHA-256 sum.
func etag(sum []byte) string {
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

func isHiddenEntry(name string) bool {
	return strings.HasPrefix(name, ".") && name != "." && name != ".well-known"
}

// hashFile returns the ETag of a static file, or ok=false when the entry
// resolves to a directory (e.g. a symlink to one) and must not be served.
func (m *Middleware) hashFile(name string) (tag string, ok bool, err error) {
	f, err := m.fsys.Open(name)
	if err != nil {
		return "", false, err
	}
	defer func() {
		//nolint:errcheck,gosec // Closing a read-only asset file after hashing.
		_ = f.Close()
	}()
	info, err := f.Stat()
	if err != nil {
		return "", false, err
	}
	if info.IsDir() {
		return "", false, nil
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", false, err
	}
	return etag(h.Sum(nil)), true, nil
}

// build walks the FS, bundles and minifies CSS/JS, indexes static files and
// swaps the result in under the write lock. The summary is logged at level.
func (m *Middleware) build(ctx context.Context, level slog.Level) error {
	var cssSrc, jsSrc bytes.Buffer
	files := map[string]staticFile{}

	err := fs.WalkDir(m.fsys, ".", func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if name == "." {
			return nil
		}
		if isHiddenEntry(d.Name()) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}

		ext := strings.ToLower(path.Ext(name))
		if contentType, ok := m.contentType(ext); ok {
			tag, isFile, err := m.hashFile(name)
			if err != nil {
				return fmt.Errorf("reading %q: %w", name, err)
			}
			if isFile {
				m.logger.Log(ctx, slog.LevelDebug, "Indexing static asset", slog.String("asset", name))
				files["/"+name] = staticFile{name: name, contentType: contentType, etag: tag}
			}
			return nil
		}

		var dst *bytes.Buffer
		separator := "\n\n"
		switch ext {
		case ".css":
			dst = &cssSrc
		case ".js":
			dst = &jsSrc
			separator = "\n;\n\n"
		default:
			m.logger.Log(ctx, slog.LevelDebug, "Skipping unsupported file extension", slog.String("asset", name))
			return nil
		}
		content, err := fs.ReadFile(m.fsys, name)
		if err != nil {
			return fmt.Errorf("reading %q: %w", name, err)
		}
		m.logger.Log(ctx, slog.LevelDebug, "Bundling asset", slog.String("asset", name))
		dst.Write(content)
		dst.WriteString(separator)
		return nil
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBuild, err)
	}

	minifier := minify.New()
	minifier.AddFunc("text/css", css.Minify)
	minifier.AddFunc("text/javascript", js.Minify)

	cssBundle, err := m.bundle(minifier, "text/css", ".css", cssSrc.Bytes())
	if err != nil {
		return err
	}
	jsBundle, err := m.bundle(minifier, "text/javascript", ".js", jsSrc.Bytes())
	if err != nil {
		return err
	}

	m.mu.Lock()
	m.css, m.js, m.files = cssBundle, jsBundle, files
	m.mu.Unlock()

	m.logger.Log(ctx, level, "Built assets",
		slog.String("css", cssBundle.Path),
		slog.String("js", jsBundle.Path),
		slog.Int("files", len(files)))
	return nil
}

// bundle minifies src and returns it as a Bundle served at a content-hashed
// path (a fixed "/output.dev<ext>" path in DevMode). Empty src gives an empty Bundle.
func (m *Middleware) bundle(minifier *minify.M, mediaType, ext string, src []byte) (Bundle, error) {
	if len(src) == 0 {
		return Bundle{}, nil
	}
	out, err := minifier.Bytes(mediaType, src)
	if err != nil {
		return Bundle{}, fmt.Errorf("%w: minifying %s: %w", ErrBuild, mediaType, err)
	}
	sum := sha256.Sum256(out)
	name := hex.EncodeToString(sum[:16])
	if m.devMode {
		name = "output.dev"
	}
	return Bundle{Path: "/" + name + ext, Contents: out, ETag: etag(sum[:])}, nil
}
