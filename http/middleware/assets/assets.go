// Package assets provides HTTP middleware for bundling, minifying, cache-busting,
// and serving static web assets.
package assets

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tdewolff/minify/v2"
	"github.com/tdewolff/minify/v2/css"
	"github.com/tdewolff/minify/v2/js"
)

var (
	// ErrInvalidDirPath indicates that the dirPath passed to New is empty, does not exist,
	// or is not a directory.
	ErrInvalidDirPath = errors.New("assets: invalid dirPath")
	// ErrNilFS indicates that a nil fs.FS was passed to NewFS.
	ErrNilFS = errors.New("assets: fsys must not be nil")
	// ErrBuild indicates that walking, reading, or minifying the asset sources failed.
	ErrBuild = errors.New("assets: failed building assets")
)

type staticFile struct {
	relPath     string
	contentType string
}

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

// Options configures an assets Middleware created with New or NewFS.
type Options struct {
	// CacheControl sets the Cache-Control response header when DevMode is false.
	CacheControl string
	// DevMode reloads and re-minifies assets on each request and disables Cache-Control.
	// Only applies to disk-backed middlewares created with New; ignored by NewFS.
	DevMode bool
	// Logger receives asset indexing and reload messages when non-nil.
	Logger *slog.Logger
	// ExtraMIMETypes registers additional file extensions (e.g., ".pdf": "application/pdf")
	// to be indexed and served as static files, or overrides built-in MIME mappings.
	// Extension keys are normalized to lowercase with a leading dot. ".css" and ".js"
	// are always bundled and minified and are ignored here.
	ExtraMIMETypes map[string]string
}

// Middleware serves bundled CSS/JS and static files from a directory or an fs.FS.
// Use CSSPath, JSPath, CSSBundle, and JSBundle for race-free concurrent access to bundle metadata.
type Middleware struct {
	mu             sync.RWMutex
	css            *Bundle
	js             *Bundle
	files          map[string]staticFile
	extraMIMETypes map[string]string
	dirPath        string
	fsys           fs.FS
	cacheDirective string
	devMode        bool
	logger         *slog.Logger
}

// New initializes a disk-backed asset middleware using structured Options.
// dirPath must be a non-empty path to an existing directory. Returned errors wrap
// ErrInvalidDirPath or ErrBuild.
func New(dirPath string, opts Options) (*Middleware, error) {
	trimmed := strings.TrimSpace(dirPath)
	if trimmed == "" {
		return nil, fmt.Errorf("%w: must not be empty", ErrInvalidDirPath)
	}
	cleaned, err := filepath.Abs(filepath.Clean(trimmed))
	if err != nil {
		return nil, fmt.Errorf("%w %q: %w", ErrInvalidDirPath, trimmed, err)
	}
	info, err := os.Stat(cleaned)
	if err != nil {
		return nil, fmt.Errorf("%w %q: %w", ErrInvalidDirPath, cleaned, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w %q: not a directory", ErrInvalidDirPath, cleaned)
	}

	m := &Middleware{
		css:            &Bundle{},
		js:             &Bundle{},
		files:          map[string]staticFile{},
		extraMIMETypes: normalizeExtraMIMETypes(opts.ExtraMIMETypes),
		dirPath:        cleaned,
		cacheDirective: opts.CacheControl,
		devMode:        opts.DevMode,
		logger:         opts.Logger,
	}
	if err := m.initAssets(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBuild, err)
	}
	return m, nil
}

// NewFS initializes an fs.FS-backed asset middleware (such as embed.FS) using structured Options.
// Options.DevMode is ignored by NewFS so embedded filesystems are never re-minified per request.
// Returned errors wrap ErrNilFS or ErrBuild.
func NewFS(fsys fs.FS, opts Options) (*Middleware, error) {
	if fsys == nil {
		return nil, ErrNilFS
	}
	m := &Middleware{
		css:            &Bundle{},
		js:             &Bundle{},
		files:          map[string]staticFile{},
		extraMIMETypes: normalizeExtraMIMETypes(opts.ExtraMIMETypes),
		fsys:           fsys,
		cacheDirective: opts.CacheControl,
		logger:         opts.Logger,
	}
	if err := m.initAssets(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBuild, err)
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
	if m.css == nil {
		return ""
	}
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
	if m.js == nil {
		return ""
	}
	return m.js.Path
}

// CSSBundle returns a race-free copy of the current CSS bundle (or an empty Bundle when m is nil).
func (m *Middleware) CSSBundle() Bundle {
	if m == nil {
		return Bundle{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.css == nil {
		return Bundle{}
	}
	return Bundle{
		Path:     m.css.Path,
		Contents: bytes.Clone(m.css.Contents),
		ETag:     m.css.ETag,
	}
}

// JSBundle returns a race-free copy of the current JS bundle (or an empty Bundle when m is nil).
func (m *Middleware) JSBundle() Bundle {
	if m == nil {
		return Bundle{}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.js == nil {
		return Bundle{}
	}
	return Bundle{
		Path:     m.js.Path,
		Contents: bytes.Clone(m.js.Contents),
		ETag:     m.js.ETag,
	}
}

// Handler returns an HTTP middleware that serves bundled CSS/JS and indexed static assets,
// passing unmatched requests to next. When m is nil, every request is passed to next.
// If next is nil, http.NotFoundHandler() is used.
func (m *Middleware) Handler(next http.Handler) http.Handler {
	if next == nil {
		next = http.NotFoundHandler()
	}
	if m == nil {
		return next
	}
	return http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			// During development hot reload assets safely under a write lock.
			if m.devMode {
				if err := m.initAssets(); err != nil {
					if m.logger != nil {
						m.logger.ErrorContext(r.Context(), "Failed to reload assets in dev mode", slog.Any("error", err))
					}
					http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
					return
				}
			}

			path := r.URL.Path

			m.mu.RLock()
			cssBundle := m.css
			jsBundle := m.js
			asset, hasAsset := m.files[path]
			m.mu.RUnlock()

			// CSS bundle request:
			if cssBundle != nil && cssBundle.Path != "" && path == cssBundle.Path {
				m.serveBundle(w, r, cssBundle, "text/css; charset=utf-8")
				return
			}

			// JS bundle request:
			if jsBundle != nil && jsBundle.Path != "" && path == jsBundle.Path {
				m.serveBundle(w, r, jsBundle, "text/javascript; charset=utf-8")
				return
			}

			// Static files (images, icons, web manifests, etc.):
			if hasAsset {
				m.serveStaticFile(w, r, asset)
				return
			}

			next.ServeHTTP(w, r)
		},
	)
}

func (m *Middleware) serveBundle(w http.ResponseWriter, r *http.Request, bundle *Bundle, contentType string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	if !m.devMode && m.cacheDirective != "" {
		w.Header().Set("Cache-Control", m.cacheDirective)
	}
	if bundle.ETag != "" {
		w.Header().Set("ETag", bundle.ETag)
	}
	w.Header().Set("Content-Type", contentType)
	http.ServeContent(w, r, bundle.Path, time.Time{}, bytes.NewReader(bundle.Contents))
}

func (m *Middleware) serveStaticFile(w http.ResponseWriter, r *http.Request, asset staticFile) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	if m.fsys != nil {
		m.serveStaticFromFS(w, r, asset)
		return
	}

	f, err := os.OpenInRoot(m.dirPath, asset.relPath)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	defer func() {
		//nolint:errcheck,gosec // Closing read-only asset file after serving.
		_ = f.Close()
	}()

	info, err := f.Stat()
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if info.IsDir() {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}

	if !m.devMode && m.cacheDirective != "" {
		w.Header().Set("Cache-Control", m.cacheDirective)
	}
	w.Header().Set("Content-Type", asset.contentType)
	http.ServeContent(w, r, info.Name(), info.ModTime(), f)
}

func (m *Middleware) serveStaticFromFS(w http.ResponseWriter, r *http.Request, asset staticFile) {
	f, err := m.fsys.Open(asset.relPath)
	if err != nil {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}
	defer func() {
		//nolint:errcheck,gosec // Closing read-only embedded asset file after serving.
		_ = f.Close()
	}()

	info, err := f.Stat()
	if err != nil {
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	if info.IsDir() {
		http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
		return
	}

	var content io.ReadSeeker
	if rs, ok := f.(io.ReadSeeker); ok {
		content = rs
	} else {
		data, err := io.ReadAll(f)
		if err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		content = bytes.NewReader(data)
	}

	if !m.devMode && m.cacheDirective != "" {
		w.Header().Set("Cache-Control", m.cacheDirective)
	}
	w.Header().Set("Content-Type", asset.contentType)
	http.ServeContent(w, r, info.Name(), info.ModTime(), content)
}

func (m *Middleware) resolveStaticContentType(ext string) (string, bool) {
	if ct, ok := m.extraMIMETypes[ext]; ok {
		return ct, true
	}
	return staticContentType(ext)
}

func staticContentType(ext string) (string, bool) {
	switch strings.ToLower(ext) {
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

func shortSHA256Hex(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:16])
}

func isHiddenEntry(name string) bool {
	return strings.HasPrefix(name, ".") && name != "." && name != ".well-known"
}

func (m *Middleware) initAssets() error {
	logInfo := func(msg, path string) {
		if m.logger != nil {
			m.logger.Info(msg, slog.String("asset", path))
		}
	}

	var cssBuilder bytes.Buffer
	var jsBuilder bytes.Buffer
	files := map[string]staticFile{}

	handleEntry := func(relPath string, readFile func() ([]byte, error)) error {
		ext := strings.ToLower(filepath.Ext(relPath))
		if contentType, ok := m.resolveStaticContentType(ext); ok {
			key := "/" + filepath.ToSlash(relPath)
			logInfo("Indexing asset", key)
			files[key] = staticFile{
				relPath:     relPath,
				contentType: contentType,
			}
			return nil
		}

		switch ext {
		case ".css":
			content, err := readFile()
			if err != nil {
				return fmt.Errorf("error reading CSS asset %q: %w", relPath, err)
			}
			logInfo("Bundling and minifying CSS", relPath)
			cssBuilder.Write(content)
			cssBuilder.WriteString("\n\n")
		case ".js":
			content, err := readFile()
			if err != nil {
				return fmt.Errorf("error reading JS asset %q: %w", relPath, err)
			}
			logInfo("Bundling and minifying JS", relPath)
			jsBuilder.Write(content)
			jsBuilder.WriteString("\n;\n\n")
		default:
			logInfo("Skipping unsupported file extension", relPath)
		}
		return nil
	}

	var err error
	if m.fsys != nil {
		err = fs.WalkDir(m.fsys, ".", func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if path == "." {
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
			return handleEntry(path, func() ([]byte, error) {
				return fs.ReadFile(m.fsys, path)
			})
		})
	} else {
		root, openErr := os.OpenRoot(m.dirPath)
		if openErr != nil {
			return fmt.Errorf("error opening asset root %q: %w", m.dirPath, openErr)
		}
		defer func() {
			//nolint:errcheck,gosec // Closing read-only asset root directory after indexing.
			_ = root.Close()
		}()
		err = filepath.WalkDir(m.dirPath, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if path == m.dirPath {
				return nil
			}
			if isHiddenEntry(d.Name()) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			rel, relErr := filepath.Rel(m.dirPath, path)
			if relErr != nil {
				return fmt.Errorf("error computing relative path for %q: %w", path, relErr)
			}
			return handleEntry(rel, func() ([]byte, error) {
				f, fErr := root.Open(rel)
				if fErr != nil {
					return nil, fErr
				}
				defer func() {
					//nolint:errcheck,gosec // Closing read-only asset file after bundling.
					_ = f.Close()
				}()
				return io.ReadAll(f)
			})
		})
	}
	if err != nil {
		return fmt.Errorf("error walking assets: %w", err)
	}

	minifier := minify.New()
	minifier.AddFunc("text/css", css.Minify)
	minifier.AddFunc("text/javascript", js.Minify)

	cssBundle := &Bundle{}
	if cssBuilder.Len() > 0 {
		cssString, err := minifier.String("text/css", cssBuilder.String())
		if err != nil {
			return fmt.Errorf("error minifying CSS: %w", err)
		}
		cssHash := shortSHA256Hex(cssString)
		cssVersion := "output.dev"
		if !m.devMode {
			cssVersion = cssHash
		}
		cssBundle = &Bundle{
			Path:     "/" + cssVersion + ".css",
			Contents: []byte(cssString),
			ETag:     `"` + cssHash + `"`,
		}
	}

	jsBundle := &Bundle{}
	if jsBuilder.Len() > 0 {
		jsString, err := minifier.String("text/javascript", jsBuilder.String())
		if err != nil {
			return fmt.Errorf("error minifying JavaScript: %w", err)
		}
		jsHash := shortSHA256Hex(jsString)
		jsVersion := "output.dev"
		if !m.devMode {
			jsVersion = jsHash
		}
		jsBundle = &Bundle{
			Path:     "/" + jsVersion + ".js",
			Contents: []byte(jsString),
			ETag:     `"` + jsHash + `"`,
		}
	}

	m.mu.Lock()
	m.css = cssBundle
	m.js = jsBundle
	m.files = files
	m.mu.Unlock()

	return nil
}
