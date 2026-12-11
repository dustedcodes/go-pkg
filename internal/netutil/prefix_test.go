package netutil

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestParsePrefix(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"10.0.0.1/8", "10.0.0.0/8"},
		{"::ffff:10.0.0.1/104", "10.0.0.0/8"},
		{"::ffff:127.0.0.1/128", "127.0.0.1/32"},
		{" 127.0.0.1 ", "127.0.0.1/32"},
		{"::ffff:127.0.0.1", "127.0.0.1/32"},
		{"::1", "::1/128"},
		{"fd00::1/8", "fd00::/8"},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			p, err := ParsePrefix(tc.raw)
			if err != nil {
				t.Fatalf("ParsePrefix(%q) failed: %v", tc.raw, err)
			}
			if p.String() != tc.want {
				t.Errorf("ParsePrefix(%q) = %q, want %q", tc.raw, p.String(), tc.want)
			}
		})
	}
}

func TestParsePrefixInvalid(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want error
	}{
		{"", errEmptyEntry},
		{"   ", errEmptyEntry},
		{"secret-bad/99", errInvalidCIDR},
		{"10.0.0.0/33", errInvalidCIDR},
		{"fe80::1%eth0/128", errInvalidCIDR},
		{"secret-bad-ip", errInvalidIP},
		{"[::1]", errInvalidIP},
		{"10.0.0.1:80", errInvalidIP},
		{"fe80::1%eth0", errInvalidIP},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			_, err := ParsePrefix(tc.raw)
			if !errors.Is(err, tc.want) {
				t.Fatalf("ParsePrefix(%q) err = %v, want %v", tc.raw, err, tc.want)
			}
			if trimmed := strings.TrimSpace(tc.raw); trimmed != "" && strings.Contains(err.Error(), trimmed) {
				t.Errorf("ParsePrefix(%q) leaked raw input in error: %v", tc.raw, err)
			}
		})
	}
}

func TestNormalizePrefix(t *testing.T) {
	for _, tc := range []struct {
		in   netip.Prefix
		want netip.Prefix
	}{
		{netip.Prefix{}, netip.Prefix{}},
		{netip.MustParsePrefix("10.1.2.3/8"), netip.MustParsePrefix("10.0.0.0/8")},
		{netip.MustParsePrefix("::ffff:192.168.1.5/112"), netip.MustParsePrefix("192.168.0.0/16")},
		{netip.MustParsePrefix("::ffff:0.0.0.0/96"), netip.MustParsePrefix("0.0.0.0/0")},
		// Below /96 the prefix spans more than the IPv4-mapped range and stays IPv6.
		{netip.MustParsePrefix("::ffff:10.0.0.1/80"), netip.MustParsePrefix("::/80")},
		{netip.MustParsePrefix("2001:db8::1/32"), netip.MustParsePrefix("2001:db8::/32")},
	} {
		t.Run(tc.in.String(), func(t *testing.T) {
			if got := NormalizePrefix(tc.in); got != tc.want {
				t.Errorf("NormalizePrefix(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestNormalizePrefixes(t *testing.T) {
	in := []netip.Prefix{
		{},
		netip.MustParsePrefix("10.1.2.3/8"),
		netip.MustParsePrefix("::ffff:192.168.1.5/112"),
	}
	snapshot := append([]netip.Prefix(nil), in...)
	got := NormalizePrefixes(in)
	if len(got) != 2 || got[0].String() != "10.0.0.0/8" || got[1].String() != "192.168.0.0/16" {
		t.Fatalf("NormalizePrefixes = %v, want [10.0.0.0/8 192.168.0.0/16]", got)
	}
	for i := range in {
		if in[i] != snapshot[i] {
			t.Fatalf("NormalizePrefixes mutated input[%d]: %v, want %v", i, in[i], snapshot[i])
		}
	}
	if got := NormalizePrefixes(nil); got == nil || len(got) != 0 {
		t.Fatalf("NormalizePrefixes(nil) = %#v, want empty non-nil slice", got)
	}
}

func FuzzParsePrefix(f *testing.F) {
	for _, seed := range []string{"10.0.0.1/8", "::ffff:10.0.0.1/104", "::1", "fe80::1%eth0", "/", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		p, err := ParsePrefix(raw)
		if err != nil {
			if !errors.Is(err, errEmptyEntry) && !errors.Is(err, errInvalidCIDR) && !errors.Is(err, errInvalidIP) {
				t.Fatalf("ParsePrefix(%q) error %v does not wrap a sentinel", raw, err)
			}
			return
		}
		if !p.IsValid() || p != p.Masked() || p.Addr().Zone() != "" {
			t.Fatalf("ParsePrefix(%q) = %v: want a valid, masked, zone-less prefix", raw, p)
		}
		if NormalizePrefix(p) != p {
			t.Fatalf("ParsePrefix(%q) = %v is not normalized", raw, p)
		}
	})
}
