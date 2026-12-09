package sig

import (
	"errors"
	"hash"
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

func TestNewRejectsFactoryReturningNilHash(t *testing.T) {
	_, err := New(func() hash.Hash { return nil }, []byte("key"))
	if !errors.Is(err, ErrNilHasher) {
		t.Errorf("New(nil-returning factory) error = %v, want ErrNilHasher", err)
	}
}
