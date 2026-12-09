package sig

import (
	"errors"
	"testing"
)

var errReadFailed = errors.New("read failed")

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errReadFailed }

func TestSignReaderWrapsErrRead(t *testing.T) {
	s, err := NewSHA256([]byte("key"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.SignReader(failingReader{})
	if !errors.Is(err, ErrRead) || !errors.Is(err, errReadFailed) {
		t.Errorf("SignReader() error = %v, want ErrRead wrapping the reader error", err)
	}
}
