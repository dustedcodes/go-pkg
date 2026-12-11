package netutil

import (
	"net/netip"
	"strings"
	"testing"
)

func TestSplitHostPort(t *testing.T) {
	tests := []struct {
		input    string
		wantHost string
		wantPort int
	}{
		{"", "", -1},
		{"example.com:80", "example.com", 80},
		{"example.com", "example.com", -1},
		{"example.com:", "example.com", -1},
		{"example.com:99999", "example.com", -1},
		{"example.com:http", "example.com", -1},
		{"127.0.0.1:8080", "127.0.0.1", 8080},
		{"127.0.0.1", "127.0.0.1", -1},
		{"[::1]:80", "::1", 80},
		{"[::1]", "::1", -1},
		{"[::ffff:10.0.0.1]:443", "10.0.0.1", 443},
		{"::ffff:10.0.0.1", "10.0.0.1", -1},
		{"[host]", "", -1},
		{"[host]:80", "", -1},
		{"[10.0.0.1]", "", -1},
		{"[::1]garbage", "", -1},
		{"[::1", "", -1},
		{"2001:db8::1", "2001:db8::1", -1},
		{"::1", "::1", -1},
		{":80", "", 80},
		{"a:b:c", "", -1},
		{"invalid", "invalid", -1},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			host, port := SplitHostPort(tt.input)
			if host != tt.wantHost || port != tt.wantPort {
				t.Errorf("SplitHostPort(%q) = (%q, %d), want (%q, %d)", tt.input, host, port, tt.wantHost, tt.wantPort)
			}
		})
	}
}

func FuzzSplitHostPort(f *testing.F) {
	for _, seed := range []string{"", "example.com:80", "[::1]:443", "[::1]", "::1", ":80", "[::1]x", "[", "a:b:c", "10.0.0.1:99999"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		host, port := SplitHostPort(s)
		if port < -1 || port > 65535 {
			t.Fatalf("SplitHostPort(%q) port = %d, out of range", s, port)
		}
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") && len(host) > 1 {
			t.Fatalf("SplitHostPort(%q) host = %q, still bracketed", s, host)
		}
		// IP hosts are normalized (e.g. "::001" becomes "::1"); other hosts
		// are returned exactly as they appear in the input.
		if _, err := netip.ParseAddr(host); host != "" && err != nil && !strings.Contains(s, host) {
			t.Fatalf("SplitHostPort(%q) host = %q, not part of the input", s, host)
		}
	})
}
