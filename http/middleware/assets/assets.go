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
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tdewolff/minify/v2"
	"github.com/tdewolff/minify/v2/css"
	"github.com/tdewolff/minify/v2/js"
)

type staticFile struct {
	relPath     string
	contentType string
}

// Bundle holds a minified, versioned virtual asset bundle (CSS or JS).
// VirtualFileName is empty when no source files were bundled.
type Bundle struct {
	VirtualFileName string
	Contents        []byte
	ETag            string
}

// Options configures an assets Middleware created with NewWithOptions or NewFSWithOptions.
type Options struct {
	// CacheControl sets the Cache-Control response header when DevMode is false.
	CacheControl string
	// DevMode reloads and re-minifies assets on each request and disables Cache-Control.
	// Only useful for disk-backed middlewares; leave false in production and with embed.FS.
	DevMode bool
	// Logger receives asset indexing and reload messages when non-nil.
	Logger *slog.Logger
	// ExtraMimeTypes registers additional lowercase file extensions (e.g., ".pdf": "application/pdf")
	// to be indexed and served as static files.
	ExtraMimeTypes map[string]string
}

// Middleware serves bundled CSS/JS and static files from a directory or an fs.FS.
//
// Concurrency note: In DevMode, CSS and JS are replaced under an internal mutex on each request.
// Use CSSPath, JSPath, CSSBundle, and JSBundle for race-free concurrent reads from handlers and templates.
type Middleware struct {
	CSS *Bundle
	JS  *Bundle

	mu             sync.RWMutex
	files          map[string]staticFile
	extraMimeTypes map[string]string
	dirPath        string
	fsys           fs.FS
	cacheDirective string
	devMode        bool
	verbose        bool
	logger         *slog.Logger
}

// NewMiddleware initializes an asset middleware backed by dirPath on disk.
// dirPath must be a non-empty path to an existing directory.
func NewMiddleware(
	dirPath string,
	cacheDirective string,
	devMode bool,
	verbose bool,
) (*Middleware, error) {
	m, err := newDiskMiddleware(dirPath, Options{
		CacheControl: cacheDirective,
		DevMode:      devMode,
	}, verbose)
	if err != nil {
		return nil, err
	}
	return m, nil
}

// NewWithOptions initializes a disk-backed asset middleware using structured Options.
// dirPath must be a non-empty path to an existing directory.
func NewWithOptions(dirPath string, opts Options) (*Middleware, error) {
	return newDiskMiddleware(dirPath, opts, false)
}

func newDiskMiddleware(dirPath string, opts Options, verbose bool) (*Middleware, error) {
	trimmed := strings.TrimSpace(dirPath)
	if trimmed == "" {
		return nil, errors.New("assets: dirPath must not be empty")
	}
	cleaned := filepath.Clean(trimmed)
	info, err := os.Stat(cleaned)
	if err != nil {
		return nil, fmt.Errorf("assets: invalid dirPath %q: %w", cleaned, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("assets: dirPath %q is not a directory", cleaned)
	}

	m := &Middleware{
		CSS:            &Bundle{},
		JS:             &Bundle{},
		files:          map[string]staticFile{},
		extraMimeTypes: normalizeExtraMimeTypes(opts.ExtraMimeTypes),
		dirPath:        cleaned,
		cacheDirective: opts.CacheControl,
		devMode:        opts.DevMode,
		verbose:        verbose,
		logger:         opts.Logger,
	}
	if err := m.initAssets(); err != nil {
		return nil, err
	}
	return m, nil
}

// NewMiddlewareFS initializes an asset middleware backed by an fs.FS (such as embed.FS).
func NewMiddlewareFS(
	fsys fs.FS,
	cacheDirective string,
	devMode bool,
	verbose bool,
) (*Middleware, error) {
	return newFSMiddleware(fsys, Options{
		CacheControl: cacheDirective,
		DevMode:      devMode,
	}, verbose)
}

// NewFSWithOptions initializes an fs.FS-backed asset middleware using structured Options.
func NewFSWithOptions(fsys fs.FS, opts Options) (*Middleware, error) {
	return newFSMiddleware(fsys, opts, false)
}

func newFSMiddleware(fsys fs.FS, opts Options, verbose bool) (*Middleware, error) {
	if fsys == nil {
		return nil, errors.New("assets: fsys must not be nil")
	}
	m := &Middleware{
		CSS:            &Bundle{},
		JS:             &Bundle{},
		files:          map[string]staticFile{},
		extraMimeTypes: normalizeExtraMimeTypes(opts.ExtraMimeTypes),
		fsys:           fsys,
		cacheDirective: opts.CacheControl,
		devMode:        opts.DevMode,
		verbose:        verbose,
		logger:         opts.Logger,
	}
	if err := m.initAssets(); err != nil {
		return nil, err
	}
	return m, nil
}

func normalizeExtraMimeTypes(extra map[string]string) map[string]string {
	if len(extra) == 0 {
		return nil
	}
	out := make(map[string]string, len(extra))
	for ext, ct := range extra {
		e := strings.ToLower(strings.TrimSpace(ext))
		v := strings.TrimSpace(ct)
		if e == "" || v == "" {
			continue
		}
		if !strings.HasPrefix(e, ".") {
			e = "." + e
		}
		out[e] = v
	}
	return out
}

// CSSPath returns the current virtual URL path of the bundled CSS asset (or "" if none).
// Safe for concurrent use in DevMode.
func (m *Middleware) CSSPath() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.CSS == nil {
		return ""
	}
	return m.CSS.VirtualFileName
}

// JSPath returns the current virtual URL path of the bundled JS asset (or "" if none).
// Safe for concurrent use in DevMode.
func (m *Middleware) JSPath() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.JS == nil {
		return ""
	}
	return m.JS.VirtualFileName
}

// CSSBundle returns a race-free copy of the current CSS bundle.
func (m *Middleware) CSSBundle() Bundle {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.CSS == nil {
		return Bundle{}
	}
	return Bundle{
		VirtualFileName: m.CSS.VirtualFileName,
		Contents:        bytes.Clone(m.CSS.Contents),
		ETag:            m.CSS.ETag,
	}
}

// JSBundle returns a race-free copy of the current JS bundle.
func (m *Middleware) JSBundle() Bundle {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.JS == nil {
		return Bundle{}
	}
	return Bundle{
		VirtualFileName: m.JS.VirtualFileName,
		Contents:        bytes.Clone(m.JS.Contents),
		ETag:            m.JS.ETag,
	}
}

// ServeFiles returns an HTTP middleware that serves bundled CSS/JS and indexed static assets.
func (m *Middleware) ServeFiles(next http.Handler) http.Handler {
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
			cssBundle := m.CSS
			jsBundle := m.JS
			asset, hasAsset := m.files[path]
			m.mu.RUnlock()

			// CSS bundle request:
			if cssBundle.VirtualFileName != "" && path == cssBundle.VirtualFileName {
				m.serveBundle(w, r, cssBundle, "text/css; charset=utf-8")
				return
			}

			// JS bundle request:
			if jsBundle.VirtualFileName != "" && path == jsBundle.VirtualFileName {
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
	http.ServeContent(w, r, bundle.VirtualFileName, time.Time{}, bytes.NewReader(bundle.Contents))
}

func (m *Middleware) serveStaticFile(w http.ResponseWriter, r *http.Request, asset staticFile) {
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
	if ct, ok := m.extraMimeTypes[ext]; ok {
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

func (m *Middleware) initAssets() error {
	logInfo := func(msg, path string) {
		if m.logger != nil {
			m.logger.Info(msg, slog.String("asset", path))
		} else if m.verbose {
			fmt.Printf("%s: %s\n", msg, path)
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
			jsBuilder.WriteString(";\n\n")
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
			if d.IsDir() || path == "." {
				return nil
			}
			return handleEntry(path, func() ([]byte, error) {
				return fs.ReadFile(m.fsys, path)
			})
		})
	} else {
		err = filepath.WalkDir(m.dirPath, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			rel, relErr := filepath.Rel(m.dirPath, path)
			if relErr != nil {
				return fmt.Errorf("error computing relative path for %q: %w", path, relErr)
			}
			return handleEntry(rel, func() ([]byte, error) {
				//nolint:gosec // path is discovered by walking the configured asset root directory.
				return os.ReadFile(path)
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
			VirtualFileName: "/" + cssVersion + ".css",
			Contents:        []byte(cssString),
			ETag:            `"` + cssHash + `"`,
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
			VirtualFileName: "/" + jsVersion + ".js",
			Contents:        []byte(jsString),
			ETag:            `"` + jsHash + `"`,
		}
	}

	m.mu.Lock()
	m.CSS = cssBundle
	m.JS = jsBundle
	m.files = files
	m.mu.Unlock()

	return nil
}
