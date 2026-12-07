// Package assets provides HTTP middleware for bundling, minifying, cache-busting,
// and serving static web assets.
package assets

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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
type Bundle struct {
	VirtualFileName string
	Contents        []byte
}

// Middleware serves bundled CSS/JS and static files from a directory.
type Middleware struct {
	CSS *Bundle
	JS  *Bundle

	mu             sync.RWMutex
	files          map[string]staticFile
	dirPath        string
	cacheDirective string
	devMode        bool
	verbose        bool
}

// NewMiddleware initializes an asset middleware for dirPath.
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
			if path == cssBundle.VirtualFileName {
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
			if path == jsBundle.VirtualFileName {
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
				return
			}

			next.ServeHTTP(w, r)
		},
	)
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

	err := filepath.WalkDir(
		m.dirPath,
		func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}

			rel, err := filepath.Rel(m.dirPath, path)
			if err != nil {
				return fmt.Errorf("error computing relative path for %q: %w", path, err)
			}

			ext := strings.ToLower(filepath.Ext(path))
			if contentType, ok := staticContentType(ext); ok {
				key := "/" + filepath.ToSlash(rel)
				logf("Indexing key %s", key)
				files[key] = staticFile{
					relPath:     rel,
					contentType: contentType,
				}
				return nil
			}

			switch ext {
			case ".css":
				//nolint:gosec // path is discovered by walking the configured asset root directory.
				content, err := os.ReadFile(path)
				if err != nil {
					return fmt.Errorf("error reading CSS asset %q: %w", path, err)
				}
				logf("Bundling and minifying %s", path)
				cssBuilder.Write(content)
				cssBuilder.WriteString("\n\n")
			case ".js":
				//nolint:gosec // path is discovered by walking the configured asset root directory.
				content, err := os.ReadFile(path)
				if err != nil {
					return fmt.Errorf("error reading JS asset %q: %w", path, err)
				}
				logf("Bundling and minifying %s", path)
				jsBuilder.Write(content)
				jsBuilder.WriteString("\n\n")
			default:
				if m.verbose {
					fmt.Printf("Unsupported file extension found in %s: %s\n", m.dirPath, path)
				}
			}
			return nil
		})
	if err != nil {
		return fmt.Errorf("error walking filepath %q: %w", m.dirPath, err)
	}

	minifier := minify.New()
	minifier.AddFunc("text/css", css.Minify)
	minifier.AddFunc("text/javascript", js.Minify)

	cssString, err := minifier.String("text/css", cssBuilder.String())
	if err != nil {
		return fmt.Errorf("error minifying CSS: %w", err)
	}

	jsString, err := minifier.String("text/javascript", jsBuilder.String())
	if err != nil {
		return fmt.Errorf("error minifying JavaScript: %w", err)
	}

	cssVersion := "output.dev"
	jsVersion := "output.dev"
	if !m.devMode {
		cssVersion = shortSHA256Hex(cssString)
		jsVersion = shortSHA256Hex(jsString)
	}

	cssBundle := &Bundle{
		VirtualFileName: "/" + cssVersion + ".css",
		Contents:        []byte(cssString),
	}
	jsBundle := &Bundle{
		VirtualFileName: "/" + jsVersion + ".js",
		Contents:        []byte(jsString),
	}

	m.mu.Lock()
	m.CSS = cssBundle
	m.JS = jsBundle
	m.files = files
	m.mu.Unlock()

	return nil
}
