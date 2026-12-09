package dotenv

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var errReadFailed = errors.New("read failed")

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errReadFailed }

func TestParseSentinelErrors(t *testing.T) {
	if _, err := Parse(nil); !errors.Is(err, ErrNilReader) {
		t.Errorf("Parse(nil) error = %v, want ErrNilReader", err)
	}
	if _, err := Parse(failingReader{}); !errors.Is(err, ErrRead) || !errors.Is(err, errReadFailed) {
		t.Errorf("Parse(failing) error = %v, want ErrRead wrapping the reader error", err)
	}

	for name, input := range map[string]string{
		"missing equals": "SECRET_VALUE_WITHOUT_EQUALS",
		"empty key":      "=secret",
		"NUL in key":     "K\x00EY=v",
		"NUL in value":   "KEY=se\x00cret",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(input))
			if !errors.Is(err, ErrParse) {
				t.Fatalf("Parse() error = %v, want ErrParse", err)
			}
			if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "SECRET") {
				t.Errorf("Parse() error %q echoes the raw line", err)
			}
		})
	}
}

func TestLoadWrapsErrReadAndErrNotExist(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.env")
	err := Load(missing)
	if !errors.Is(err, ErrRead) || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Load() error = %v, want ErrRead and os.ErrNotExist", err)
	}
}
