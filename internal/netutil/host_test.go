package netutil

import "testing"

func TestStripPort(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"example.com", "example.com"},
		{"example.com:8080", "example.com"},
		{"example.com:", "example.com"},
		{"[::1]", "[::1]"},
		{"[::1]:8080", "[::1]"},
		{"[::1", "[::1"},
		{"::1", "::1"},
		{"", ""},
	} {
		if got := StripPort(tc.in); got != tc.want {
			t.Errorf("StripPort(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestLookupHost(t *testing.T) {
	m := map[string]string{
		"example.com":            "any-port",
		"admin.example.com:8443": "exact-port",
		"[::1]":                  "ipv6",
	}
	for _, tc := range []struct {
		host   string
		want   string
		wantOK bool
	}{
		{"example.com", "any-port", true},
		{" EXAMPLE.com:8080 ", "any-port", true},
		{"admin.example.com:8443", "exact-port", true},
		{"admin.example.com", "", false},
		{"admin.example.com:443", "", false},
		{"[::1]:3000", "ipv6", true},
		{"example.com.evil.com", "", false},
		{"evil.com:8080", "", false},
		{"", "", false},
	} {
		got, ok := LookupHost(m, tc.host)
		if got != tc.want || ok != tc.wantOK {
			t.Errorf("LookupHost(%q) = (%q, %v), want (%q, %v)", tc.host, got, ok, tc.want, tc.wantOK)
		}
	}
}
