package proxy

import (
	"errors"
	"strings"
	"testing"
)

func TestParseTrustedProxiesWrapsErrInvalidPrefix(t *testing.T) {
	for name, entry := range map[string]string{
		"empty":        "  ",
		"invalid IP":   "not-an-ip-secret",
		"invalid CIDR": "10.0.0.0/99",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseTrustedProxies("10.0.0.0/8", entry)
			if !errors.Is(err, ErrInvalidPrefix) {
				t.Fatalf("ParseTrustedProxies() error = %v, want ErrInvalidPrefix", err)
			}
			if !strings.Contains(err.Error(), "index 1") {
				t.Errorf("error %q does not identify the entry index", err)
			}
			if strings.Contains(err.Error(), "secret") {
				t.Errorf("error %q echoes the raw entry", err)
			}
		})
	}
}
