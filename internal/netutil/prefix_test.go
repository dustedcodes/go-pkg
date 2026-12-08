package netutil

import (
	"errors"
	"strings"
	"testing"
)

func TestParsePrefix(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"10.0.0.1/8", "10.0.0.0/8"},
		{" 127.0.0.1 ", "127.0.0.1/32"},
		{"::ffff:127.0.0.1", "127.0.0.1/32"},
		{"::1", "::1/128"},
		{"fd00::1/8", "fd00::/8"},
	} {
		p, err := ParsePrefix(tc.raw)
		if err != nil {
			t.Fatalf("ParsePrefix(%q) failed: %v", tc.raw, err)
		}
		if p.String() != tc.want {
			t.Errorf("ParsePrefix(%q) = %q, want %q", tc.raw, p.String(), tc.want)
		}
	}

	for _, tc := range []struct {
		raw  string
		want error
	}{
		{"", ErrEmptyEntry},
		{"   ", ErrEmptyEntry},
		{"secret-bad/99", ErrInvalidCIDR},
		{"secret-bad-ip", ErrInvalidIP},
	} {
		_, err := ParsePrefix(tc.raw)
		if !errors.Is(err, tc.want) {
			t.Errorf("ParsePrefix(%q) err = %v, want %v", tc.raw, err, tc.want)
		}
		if trimmed := strings.TrimSpace(tc.raw); trimmed != "" && strings.Contains(err.Error(), trimmed) {
			t.Errorf("ParsePrefix(%q) leaked raw input in error: %v", tc.raw, err)
		}
	}
}
