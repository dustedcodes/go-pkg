package webfile

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

var (
	errSeekFailed = errors.New("seek failed")
	errReadFailed = errors.New("read failed")
)

type faultyReadSeeker struct {
	failSeek bool
	failRead bool
	readErr  error
}

func (f *faultyReadSeeker) Read([]byte) (int, error) {
	if f.readErr != nil {
		return 0, f.readErr
	}
	if f.failRead {
		return 0, errReadFailed
	}
	return 0, io.EOF
}

func (f *faultyReadSeeker) Seek(int64, int) (int64, error) {
	if f.failSeek {
		return 0, errSeekFailed
	}
	return 0, nil
}

func TestSentinelErrors(t *testing.T) {
	funcs := map[string]func(io.ReadSeeker) (string, error){
		"DetectContentType": DetectContentType,
		"SHA256":            SHA256,
		"HMACSHA256": func(r io.ReadSeeker) (string, error) {
			return HMACSHA256(r, []byte("key"))
		},
	}
	for name, fn := range funcs {
		t.Run(name, func(t *testing.T) {
			if _, err := fn(nil); !errors.Is(err, ErrNilReader) {
				t.Errorf("nil reader: error = %v, want ErrNilReader", err)
			}
			_, err := fn(&faultyReadSeeker{failSeek: true})
			if !errors.Is(err, ErrSeek) || !errors.Is(err, errSeekFailed) {
				t.Errorf("seek failure: error = %v, want ErrSeek wrapping the seek error", err)
			}
			_, err = fn(&faultyReadSeeker{failRead: true})
			if !errors.Is(err, ErrRead) || !errors.Is(err, errReadFailed) {
				t.Errorf("read failure: error = %v, want ErrRead wrapping the read error", err)
			}
		})
	}

	if _, err := HMACSHA256(bytes.NewReader(nil), nil); !errors.Is(err, ErrEmptyKey) {
		t.Errorf("HMACSHA256(empty key) error = %v, want ErrEmptyKey", err)
	}

	// Genuine io.ErrUnexpectedEOF from the underlying reader must surface as ErrRead.
	_, err := DetectContentType(&faultyReadSeeker{readErr: io.ErrUnexpectedEOF})
	if !errors.Is(err, ErrRead) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("DetectContentType(ErrUnexpectedEOF) error = %v, want ErrRead wrapping io.ErrUnexpectedEOF", err)
	}
}
