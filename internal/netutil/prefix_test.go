package netutil

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestParsePrefixAndAddr(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"10.0.0.1/8", "10.0.0.0/8"},
		{"::ffff:10.0.0.1/104", "10.0.0.0/8"},
		{"::ffff:127.0.0.1/128", "127.0.0.1/32"},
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
		want string
	}{
		{"10.1.2.3:443", "10.1.2.3"},
		{" [::ffff:10.1.2.3]:443 ", "10.1.2.3"},
		{"[::1]", "::1"},
		{"[::ffff:10.1.2.3]", "10.1.2.3"},
		{"2001:db8::1", "2001:db8::1"},
	} {
		addr, ok := ParseAddr(tc.raw)
		if !ok || addr.String() != tc.want {
			t.Errorf("ParseAddr(%q) = (%v, %v), want %q", tc.raw, addr, ok, tc.want)
		}
	}

	for _, invalid := range []string{
		"",
		"   ",
		"not-an-ip",
		"10.0.0.1:",
		"10.0.0.1:notaport",
		"10.0.0.1:99999",
		"[10.0.0.1]",
		"[10.0.0.1]:80",
		"fe80::1%eth0",
		"[fe80::1%eth0]",
		"[fe80::1%eth0]:443",
	} {
		if addr, ok := ParseAddr(invalid); ok {
			t.Errorf("ParseAddr(%q) = (%v, true), want false", invalid, addr)
		}
	}

	for _, tc := range []struct {
		raw  string
		want error
	}{
		{"", ErrEmptyEntry},
		{"   ", ErrEmptyEntry},
		{"secret-bad/99", ErrInvalidCIDR},
		{"fe80::1%eth0/128", ErrInvalidCIDR},
		{"secret-bad-ip", ErrInvalidIP},
		{"fe80::1%eth0", ErrInvalidIP},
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

func TestIsValidHost(t *testing.T) {
	for _, valid := range []string{
		"example.com",
		"example.com:8080",
		"127.0.0.1",
		"127.0.0.1:443",
		"[::1]",
		"[2001:db8::1]:8443",
		"localhost",
	} {
		if !IsValidHost(valid) {
			t.Errorf("IsValidHost(%q) = false, want true", valid)
		}
	}

	for _, invalid := range []string{
		"",
		":8080",
		"[::1",
		"example.com:notaport",
		"example.com:99999",
		"example.com:80:443",
		"https://example.com",
		"example.com/path",
		`example.com\path`,
		"example.com?q=1",
		"example.com#frag",
		"user@example.com",
		"example.com%2fevil.com",
		"example.com bad",
		"example.com\r\n",
		"example.com\u0085",
		"example.com\u00a0",
	} {
		if IsValidHost(invalid) {
			t.Errorf("IsValidHost(%q) = true, want false", invalid)
		}
	}
}

func TestNormalizePrefixes(t *testing.T) {
	in := []netip.Prefix{
		{},
		netip.MustParsePrefix("10.1.2.3/8"),
		netip.MustParsePrefix("::ffff:192.168.1.5/112"),
	}
	got := NormalizePrefixes(in)
	if len(got) != 2 || got[0].String() != "10.0.0.0/8" || got[1].String() != "192.168.0.0/16" {
		t.Fatalf("NormalizePrefixes = %v, want [10.0.0.0/8 192.168.0.0/16]", got)
	}
}
