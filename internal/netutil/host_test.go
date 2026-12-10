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
		if got := stripPort(tc.in); got != tc.want {
			t.Errorf("stripPort(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestMatchHost(t *testing.T) {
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
		{"::1", "", false},
		{"example.com.evil.com", "", false},
		{"evil.example.com", "", false},
		{"evil.com:8080", "", false},
		{"", "", false},
	} {
		t.Run(tc.host, func(t *testing.T) {
			got, ok := MatchHost(m, tc.host)
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("MatchHost(%q) = (%q, %v), want (%q, %v)", tc.host, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func TestIsValidHost(t *testing.T) {
	for _, valid := range []string{
		"example.com",
		"example.com:8080",
		"example.com:0",
		"127.0.0.1",
		"127.0.0.1:443",
		"[::1]",
		"[2001:db8::1]:8443",
		"localhost",
	} {
		t.Run(valid, func(t *testing.T) {
			if !IsValidHost(valid) {
				t.Errorf("IsValidHost(%q) = false, want true", valid)
			}
		})
	}
}

func TestIsValidHostInvalid(t *testing.T) {
	for _, invalid := range []string{
		"",
		":8080",
		"[::1",
		"::1",
		"example.com:",
		"[::1]:",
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
		"[fe80::1%25eth0]",
		"example.com bad",
		"example.com\r\n",
		"example.com\u0085",
		"example.com ",
	} {
		t.Run(invalid, func(t *testing.T) {
			if IsValidHost(invalid) {
				t.Errorf("IsValidHost(%q) = true, want false", invalid)
			}
		})
	}
}

func FuzzIsValidHost(f *testing.F) {
	for _, seed := range []string{"example.com:8080", "[::1]:443", "example.com:", "user@example.com", "EXAMPLE.com", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, host string) {
		if !IsValidHost(host) {
			return
		}
		// Hosts accepted for URL construction must stay valid when normalized or port-stripped,
		// since callers store normalized hosts and match their port-less forms.
		if n := NormalizeHost(host); !IsValidHost(n) {
			t.Fatalf("IsValidHost(%q) = true but NormalizeHost form %q is invalid", host, n)
		}
		if bare := stripPort(host); !IsValidHost(bare) {
			t.Fatalf("IsValidHost(%q) = true but stripPort form %q is invalid", host, bare)
		}
	})
}

func FuzzMatchHost(f *testing.F) {
	m := map[string]string{
		"example.com":            "example.com",
		"admin.example.com:8443": "admin.example.com:8443",
		"[::1]":                  "[::1]",
	}
	for _, seed := range []string{"example.com:8080", "ADMIN.example.com:8443", "admin.example.com", "[::1]:80", "example.com.evil.com", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, reqHost string) {
		key, ok := MatchHost(m, reqHost)
		if !ok {
			return
		}
		// A match must be the normalized host itself or its port-less form, never a
		// partial, suffix, or prefix match.
		if host := NormalizeHost(reqHost); key != host && key != stripPort(host) {
			t.Fatalf("MatchHost(%q) matched unrelated entry %q", reqHost, key)
		}
	})
}
