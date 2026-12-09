package sig

import (
	"crypto/sha256"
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

func TestNewRejectsInvalidHashFactory(t *testing.T) {
	shared := sha256.New()
	for name, factory := range map[string]HashFactory{
		"same instance": func() hash.Hash { return shared },
		"panics":        func() hash.Hash { panic("boom") },
		"panics on second call": func() func() hash.Hash {
			calls := 0
			return func() hash.Hash {
				calls++
				if calls > 1 {
					panic("boom")
				}
				return sha256.New()
			}
		}(),
	} {
		if _, err := New(factory, []byte("key")); !errors.Is(err, ErrInvalidHasher) {
			t.Errorf("%s: New() error = %v, want ErrInvalidHasher", name, err)
		}
	}
	if _, err := New(sha256.New, []byte("key")); err != nil {
		t.Errorf("New(sha256.New) error = %v, want nil", err)
	}
}
