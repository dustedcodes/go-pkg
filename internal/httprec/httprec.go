// Package httprec provides an http.ResponseWriter wrapper that records the final status
// code, the number of body bytes written, and whether the response has started, shared by
// the requestlog and recoverer middlewares.
package httprec

import (
	"errors"
	"io"
	"net/http"
)

// Recorder wraps an http.ResponseWriter to record the final status code, the body bytes
// written, and whether the response has started (a final status has been sent).
// It forwards ReadFrom (so sendfile still works), Flush via FlushError, and exposes the
// underlying writer through Unwrap for http.ResponseController.
type Recorder struct {
	http.ResponseWriter
	status  int
	written int64
	started bool
}

// New returns a Recorder wrapping w.
func New(w http.ResponseWriter) *Recorder {
	return &Recorder{ResponseWriter: w, status: http.StatusOK}
}

// Status returns the final status code written, or 200 OK if none has been written yet.
func (r *Recorder) Status() int { return r.status }

// BytesWritten returns the number of body bytes written so far.
func (r *Recorder) BytesWritten() int64 { return r.written }

// Started reports whether a final status (anything but an informational 1xx other than
// 101 Switching Protocols) has been sent, after which the status can no longer change.
func (r *Recorder) Started() bool { return r.started }

// WriteHeader records the final status code and forwards it to the underlying writer.
// Informational 1xx responses (except 101 Switching Protocols) are passed through
// without being recorded as the final status. Calls after the response started are ignored.
func (r *Recorder) WriteHeader(code int) {
	if r.started {
		return
	}
	r.ResponseWriter.WriteHeader(code)
	if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
		return
	}
	r.status = code
	r.started = true
}

// Write writes b to the underlying writer, sending an implicit 200 OK header first
// if needed, and counts the bytes written.
func (r *Recorder) Write(b []byte) (int, error) {
	if !r.started {
		r.WriteHeader(http.StatusOK)
	}
	n, err := r.ResponseWriter.Write(b)
	r.written += int64(n)
	return n, err
}

// ReadFrom copies src to the underlying writer, counting the bytes written, so
// io.Copy (and http.ServeContent) can still use the writer's ReadFrom, e.g.
// sendfile on a *net.TCPConn.
func (r *Recorder) ReadFrom(src io.Reader) (int64, error) {
	if !r.started {
		r.WriteHeader(http.StatusOK)
	}
	n, err := io.Copy(r.ResponseWriter, src)
	r.written += n
	return n, err
}

// FlushError forwards Flush via http.ResponseController and records an implicit
// 200 OK as started if the underlying writer supports flushing and no final status
// has been written yet.
func (r *Recorder) FlushError() error {
	err := http.NewResponseController(r.ResponseWriter).Flush()
	if !errors.Is(err, http.ErrNotSupported) && !r.started {
		r.status = http.StatusOK
		r.started = true
	}
	return err
}

// Unwrap exposes the underlying http.ResponseWriter so http.ResponseController
// and optional interfaces (Flusher, Hijacker) continue to work.
func (r *Recorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}
