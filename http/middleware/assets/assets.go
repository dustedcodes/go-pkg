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
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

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
}

// Middleware serves bundled CSS/JS and static files from a directory or an fs.FS.
type Middleware struct {
	CSS *Bundle
	JS  *Bundle

	mu             sync.RWMutex
	files          map[string]staticFile
	dirPath        string
	fsys           fs.FS
	cacheDirective string
	devMode        bool
	verbose        bool
}

// NewMiddleware initializes an asset middleware backed by dirPath on disk.
func NewMiddleware(
	dirPath string,
	cacheDirective string,
	devMode bool,
	verbose bool,
) (*Middleware, error) {
	m := &Middleware{
		CSS:            &Bundle{},
		JS:             &Bundle{},
		files:          map[string]staticFile{},
		dirPath:        filepath.Clean(dirPath),
		cacheDirective: cacheDirective,
		devMode:        devMode,
		verbose:        verbose,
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
	if fsys == nil {
		return nil, errors.New("assets: fsys must not be nil")
	}
	m := &Middleware{
		CSS:            &Bundle{},
		JS:             &Bundle{},
		files:          map[string]staticFile{},
		fsys:           fsys,
		cacheDirective: cacheDirective,
		devMode:        devMode,
		verbose:        verbose,
	}
	if err := m.initAssets(); err != nil {
		return nil, err
	}
	return m, nil
}

// ServeFiles returns an HTTP middleware that serves bundled CSS/JS and indexed static assets.
func (m *Middleware) ServeFiles(next http.Handler) http.Handler {
	return http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			// During development hot reload assets safely under a write lock.
			if m.devMode {
				if err := m.initAssets(); err != nil {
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
				if !m.devMode && m.cacheDirective != "" {
					w.Header().Set("Cache-Control", m.cacheDirective)
				}
				w.Header().Set("Content-Type", "text/css; charset=utf-8")
				if _, err := w.Write(cssBundle.Contents); err != nil {
					return
				}
				return
			}

			// JS bundle request:
			if jsBundle.VirtualFileName != "" && path == jsBundle.VirtualFileName {
				if !m.devMode && m.cacheDirective != "" {
					w.Header().Set("Cache-Control", m.cacheDirective)
				}
				w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
				if _, err := w.Write(jsBundle.Contents); err != nil {
					return
				}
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

func staticContentType(ext string) (string, bool) {
	switch strings.ToLower(ext) {
	case ".svg":
		return "image/svg+xml", true
	case ".png":
		return "image/png", true
	case ".jpg", ".jpeg":
		return "image/jpeg", true
	case ".webp":
		return "image/webp", true
	case ".ico":
		return "image/x-icon", true
	case ".woff2":
		return "font/woff2", true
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
	logf := func(format, msg string) {
		if m.verbose {
			fmt.Printf(format+"\n", msg)
		}
	}

	var cssBuilder bytes.Buffer
	var jsBuilder bytes.Buffer
	files := map[string]staticFile{}

	handleEntry := func(relPath string, readFile func() ([]byte, error)) error {
		ext := strings.ToLower(filepath.Ext(relPath))
		if contentType, ok := staticContentType(ext); ok {
			key := "/" + filepath.ToSlash(relPath)
			logf("Indexing key %s", key)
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
			logf("Bundling and minifying %s", relPath)
			cssBuilder.Write(content)
			cssBuilder.WriteString("\n\n")
		case ".js":
			content, err := readFile()
			if err != nil {
				return fmt.Errorf("error reading JS asset %q: %w", relPath, err)
			}
			logf("Bundling and minifying %s", relPath)
			jsBuilder.Write(content)
			jsBuilder.WriteString("\n\n")
		default:
			if m.verbose {
				fmt.Printf("Unsupported file extension found: %s\n", relPath)
			}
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
		cssVersion := "output.dev"
		if !m.devMode {
			cssVersion = shortSHA256Hex(cssString)
		}
		cssBundle = &Bundle{
			VirtualFileName: "/" + cssVersion + ".css",
			Contents:        []byte(cssString),
		}
	}

	jsBundle := &Bundle{}
	if jsBuilder.Len() > 0 {
		jsString, err := minifier.String("text/javascript", jsBuilder.String())
		if err != nil {
			return fmt.Errorf("error minifying JavaScript: %w", err)
		}
		jsVersion := "output.dev"
		if !m.devMode {
			jsVersion = shortSHA256Hex(jsString)
		}
		jsBundle = &Bundle{
			VirtualFileName: "/" + jsVersion + ".js",
			Contents:        []byte(jsString),
		}
	}

	m.mu.Lock()
	m.CSS = cssBundle
	m.JS = jsBundle
	m.files = files
	m.mu.Unlock()

	return nil
}
