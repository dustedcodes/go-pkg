package httprec

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// codesWriter records every status code and the body, treating 1xx as informational
// like net/http does (httptest.ResponseRecorder treats them as final).
type codesWriter struct {
	header http.Header
	codes  []int
	body   strings.Builder
}

func (c *codesWriter) Header() http.Header         { return c.header }
func (c *codesWriter) Write(b []byte) (int, error) { return c.body.Write(b) }
func (c *codesWriter) WriteHeader(code int)        { c.codes = append(c.codes, code) }

func TestRecorder(t *testing.T) {
	w := &codesWriter{header: http.Header{}}
	r := New(w)
	if r.Started() || r.Status() != http.StatusOK || r.BytesWritten() != 0 {
		t.Fatalf("new recorder: started=%v status=%d bytes=%d", r.Started(), r.Status(), r.BytesWritten())
	}

	r.WriteHeader(http.StatusEarlyHints)
	if r.Started() || r.Status() != http.StatusOK {
		t.Fatalf("after 103: started=%v status=%d, want not started", r.Started(), r.Status())
	}

	r.WriteHeader(http.StatusTeapot)
	r.WriteHeader(http.StatusInternalServerError) // ignored after start
	if _, err := r.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ReadFrom(struct{ io.Reader }{strings.NewReader("defg")}); err != nil {
		t.Fatal(err)
	}
	if !r.Started() || r.Status() != http.StatusTeapot || r.BytesWritten() != 7 || w.body.String() != "abcdefg" {
		t.Fatalf("started=%v status=%d bytes=%d body=%q", r.Started(), r.Status(), r.BytesWritten(), w.body.String())
	}
	if len(w.codes) != 2 || w.codes[0] != http.StatusEarlyHints || w.codes[1] != http.StatusTeapot {
		t.Errorf("forwarded codes = %v, want [103 418]", w.codes)
	}
	if r.Unwrap() != w {
		t.Error("Unwrap must return the wrapped writer")
	}
}

func TestRecorderImplicitStart(t *testing.T) {
	for name, start := range map[string]func(*Recorder) error{
		"Write":    func(r *Recorder) error { _, err := r.Write([]byte("x")); return err },
		"ReadFrom": func(r *Recorder) error { _, err := r.ReadFrom(strings.NewReader("x")); return err },
		"Flush":    (*Recorder).FlushError,
		"101":      func(r *Recorder) error { r.WriteHeader(http.StatusSwitchingProtocols); return nil },
	} {
		t.Run(name, func(t *testing.T) {
			r := New(httptest.NewRecorder())
			if err := start(r); err != nil {
				t.Fatal(err)
			}
			if !r.Started() {
				t.Errorf("%s did not mark the response as started", name)
			}
		})
	}
}

// plainWriter supports neither Flush nor ReadFrom.
type plainWriter struct{ header http.Header }

func (p *plainWriter) Header() http.Header       { return p.header }
func (*plainWriter) Write(b []byte) (int, error) { return len(b), nil }
func (*plainWriter) WriteHeader(int)             {}

func TestRecorderFlushUnsupported(t *testing.T) {
	r := New(&plainWriter{header: http.Header{}})
	if err := r.FlushError(); !errors.Is(err, http.ErrNotSupported) {
		t.Fatalf("FlushError() = %v, want http.ErrNotSupported", err)
	}
	if r.Started() {
		t.Error("an unsupported Flush must not mark the response as started")
	}
}
