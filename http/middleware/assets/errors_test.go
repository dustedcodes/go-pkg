package assets

import (
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

var errOpenFailed = errors.New("open failed")

// failingFS lists a CSS file but fails when it is opened or read.
type failingFS struct{ fstest.MapFS }

func (f failingFS) Open(name string) (fs.File, error) {
	if name == "a.css" {
		return nil, errOpenFailed
	}
	return f.MapFS.Open(name)
}

func (f failingFS) ReadFile(name string) ([]byte, error) {
	if name == "a.css" {
		return nil, errOpenFailed
	}
	return f.MapFS.ReadFile(name)
}

func TestNilMiddlewareDoesNotPanic(t *testing.T) {
	var m *Middleware
	if got := m.CSSPath(); got != "" {
		t.Errorf("CSSPath() = %q, want empty", got)
	}
	if got := m.JSPath(); got != "" {
		t.Errorf("JSPath() = %q, want empty", got)
	}
	if got := m.CSSBundle(); got.Path != "" || got.Contents != nil {
		t.Errorf("CSSBundle() = %+v, want empty", got)
	}
	if got := m.JSBundle(); got.Path != "" || got.Contents != nil {
		t.Errorf("JSBundle() = %+v, want empty", got)
	}

	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusTeapot)
	})
	rec := httptest.NewRecorder()
	m.Handler(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x.css", nil))
	if !called || rec.Code != http.StatusTeapot {
		t.Errorf("nil Middleware did not pass the request to next (code %d)", rec.Code)
	}

	rec = httptest.NewRecorder()
	m.Handler(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("nil Middleware with nil next: code = %d, want 404", rec.Code)
	}
}

func TestConstructorSentinelErrors(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file.txt")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	for name, path := range map[string]string{
		"empty":         "  ",
		"missing":       filepath.Join(dir, "missing"),
		"not directory": file,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := New(path, Options{}); !errors.Is(err, ErrInvalidDirPath) {
				t.Errorf("New() error = %v, want ErrInvalidDirPath", err)
			}
		})
	}
	if _, err := New(filepath.Join(dir, "missing"), Options{}); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("New() error = %v, want wrapped os.ErrNotExist", err)
	}

	if _, err := NewFS(nil, Options{}); !errors.Is(err, ErrNilFS) {
		t.Errorf("NewFS(nil) error = %v, want ErrNilFS", err)
	}

	broken := failingFS{fstest.MapFS{"a.css": {Data: []byte("body{}")}}}
	_, err := NewFS(broken, Options{})
	if !errors.Is(err, ErrBuild) || !errors.Is(err, errOpenFailed) {
		t.Errorf("NewFS(broken) error = %v, want ErrBuild wrapping the read error", err)
	}
}
