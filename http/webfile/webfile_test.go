package webfile

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

// faultyReadSeeker wraps a bytes.Reader and fails the readFailAt-th Read (1-based,
// 0 = never, after delivering any data requested so far) and the seekFailAt-th Seek.
type faultyReadSeeker struct {
	r          *bytes.Reader
	readErr    error
	readFailAt int
	seekFailAt int
	reads      int
	seeks      int
}

var (
	errInjectedRead = errors.New("injected read failure")
	errInjectedSeek = errors.New("injected seek failure")
)

func (f *faultyReadSeeker) Read(p []byte) (int, error) {
	f.reads++
	if f.reads == f.readFailAt {
		return 0, f.readErr
	}
	// Small reads so a failure can happen mid-stream.
	return f.r.Read(p[:min(len(p), 64)])
}

func (f *faultyReadSeeker) Seek(offset int64, whence int) (int64, error) {
	f.seeks++
	if f.seeks == f.seekFailAt {
		return 0, errInjectedSeek
	}
	return f.r.Seek(offset, whence)
}

func (f *faultyReadSeeker) offset(t *testing.T) int64 {
	t.Helper()
	pos, err := f.r.Seek(0, io.SeekCurrent)
	if err != nil {
		t.Fatal(err)
	}
	return pos
}

func TestDetectContentType(t *testing.T) {
	png := []byte("\x89PNG\r\n\x1a\n")
	html := []byte("<!DOCTYPE html><html>")
	for _, tc := range []struct {
		name    string
		content []byte
		want    string
	}{
		{"empty", nil, "text/plain; charset=utf-8"},
		{"png", append(bytes.Clone(png), 0, 0, 0), "image/png"},
		{"html", html, "text/html; charset=utf-8"},
		{"pdf", []byte("%PDF-1.7\n"), "application/pdf"},
		{"binary", []byte{0, 1, 2, 3, 0xff}, "application/octet-stream"},
		// Only the first 512 bytes matter: PNG magic after them must not change the result.
		{"html then png after 512", append(append(bytes.Clone(html), bytes.Repeat([]byte(" "), 600)...), png...), "text/html; charset=utf-8"},
		{"exactly 512", append(bytes.Clone(png), bytes.Repeat([]byte{0}, sniffLen-len(png))...), "image/png"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := bytes.NewReader(tc.content)
			if _, err := r.Seek(int64(len(tc.content)/2), io.SeekStart); err != nil {
				t.Fatal(err) // start mid-stream: sniffing must still begin at offset 0
			}
			got, err := DetectContentType(r)
			if err != nil || got != tc.want {
				t.Fatalf("DetectContentType = (%q, %v), want %q", got, err, tc.want)
			}
			if pos, _ := r.Seek(0, io.SeekCurrent); pos != 0 {
				t.Fatalf("reader left at offset %d, want 0", pos)
			}
		})
	}
}

func TestSHA256(t *testing.T) {
	for _, tc := range []struct {
		content string
		want    string
	}{
		{"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
		{strings.Repeat("a", 1_000_000), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"},
	} {
		r := strings.NewReader(tc.content)
		if _, err := r.Seek(int64(len(tc.content)/2), io.SeekStart); err != nil {
			t.Fatal(err)
		}
		got, err := SHA256(r)
		if err != nil || got != tc.want {
			t.Errorf("SHA256(%d bytes) = (%s, %v), want %s", len(tc.content), got, err, tc.want)
		}
		if pos, _ := r.Seek(0, io.SeekCurrent); pos != 0 {
			t.Errorf("SHA256 left reader at offset %d, want 0", pos)
		}
	}
}

func TestFunctionsCanBeChained(t *testing.T) {
	content := append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{7}, 2000)...)
	r := bytes.NewReader(content)
	ct, err := DetectContentType(r)
	if err != nil || ct != "image/png" {
		t.Fatalf("DetectContentType = (%q, %v)", ct, err)
	}
	if _, err = SHA256(r); err != nil {
		t.Fatal(err)
	}
	saved, err := io.ReadAll(r)
	if err != nil || !bytes.Equal(saved, content) {
		t.Fatal("reading the file after DetectContentType and SHA256 did not return the full content")
	}
}

func TestNilReader(t *testing.T) {
	if _, err := DetectContentType(nil); !errors.Is(err, ErrNilReader) {
		t.Errorf("DetectContentType(nil) err = %v, want ErrNilReader", err)
	}
	if _, err := SHA256(nil); !errors.Is(err, ErrNilReader) {
		t.Errorf("SHA256(nil) err = %v, want ErrNilReader", err)
	}
}

func TestErrors(t *testing.T) {
	funcs := map[string]func(io.ReadSeeker) (string, error){
		"DetectContentType": DetectContentType,
		"SHA256":            SHA256,
	}
	for name, fn := range funcs {
		t.Run(name, func(t *testing.T) {
			content := bytes.Repeat([]byte("x"), 300)
			newReader := func(readFailAt, seekFailAt int, readErr error) *faultyReadSeeker {
				return &faultyReadSeeker{r: bytes.NewReader(content), readErr: readErr, readFailAt: readFailAt, seekFailAt: seekFailAt}
			}

			t.Run("read fails mid-stream", func(t *testing.T) {
				f := newReader(3, 0, errInjectedRead)
				_, err := fn(f)
				if !errors.Is(err, ErrRead) || !errors.Is(err, errInjectedRead) || errors.Is(err, ErrSeek) {
					t.Fatalf("err = %v, want ErrRead wrapping the read error", err)
				}
				if pos := f.offset(t); pos != 0 {
					t.Fatalf("reader left at offset %d after read error, want 0", pos)
				}
			})
			t.Run("truncated upload", func(t *testing.T) {
				_, err := fn(newReader(2, 0, io.ErrUnexpectedEOF))
				if !errors.Is(err, ErrRead) || !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatalf("err = %v, want ErrRead wrapping io.ErrUnexpectedEOF", err)
				}
			})
			t.Run("first seek fails", func(t *testing.T) {
				f := newReader(0, 1, nil)
				_, err := fn(f)
				if !errors.Is(err, ErrSeek) || !errors.Is(err, errInjectedSeek) || f.reads != 0 {
					t.Fatalf("err = %v after %d reads, want ErrSeek before any read", err, f.reads)
				}
			})
			t.Run("final seek fails", func(t *testing.T) {
				_, err := fn(newReader(0, 2, nil))
				if !errors.Is(err, ErrSeek) || errors.Is(err, ErrRead) {
					t.Fatalf("err = %v, want ErrSeek only", err)
				}
			})
			t.Run("read and seek fail", func(t *testing.T) {
				_, err := fn(newReader(2, 2, errInjectedRead))
				if !errors.Is(err, ErrRead) || !errors.Is(err, ErrSeek) {
					t.Fatalf("err = %v, want ErrRead and ErrSeek joined", err)
				}
			})
		})
	}
}
