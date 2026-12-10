package netutil

import "testing"

func TestParseAddr(t *testing.T) {
	for _, tc := range []struct{ raw, want string }{
		{"10.1.2.3", "10.1.2.3"},
		{"10.1.2.3:443", "10.1.2.3"},
		{" [::ffff:10.1.2.3]:443 ", "10.1.2.3"},
		{"[::1]", "::1"},
		{"[::1]:8080", "::1"},
		{"[::ffff:10.1.2.3]", "10.1.2.3"},
		{"::ffff:10.1.2.3", "10.1.2.3"},
		{"2001:db8::1", "2001:db8::1"},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			addr, ok := ParseAddr(tc.raw)
			if !ok || addr.String() != tc.want {
				t.Errorf("ParseAddr(%q) = (%v, %v), want (%s, true)", tc.raw, addr, ok, tc.want)
			}
		})
	}
}

func TestParseAddrInvalid(t *testing.T) {
	for _, raw := range []string{
		"",
		"   ",
		"not-an-ip",
		"10.0.0.1:",
		"10.0.0.1:notaport",
		"10.0.0.1:99999",
		"[10.0.0.1]",
		"[10.0.0.1]:80",
		"[::1",
		"::1]",
		"[]",
		"[[::1]]",
		"fe80::1%eth0",
		"[fe80::1%eth0]",
		"[fe80::1%eth0]:443",
	} {
		t.Run(raw, func(t *testing.T) {
			if addr, ok := ParseAddr(raw); ok {
				t.Errorf("ParseAddr(%q) = (%v, true), want false", raw, addr)
			}
		})
	}
}

func FuzzParseAddr(f *testing.F) {
	for _, seed := range []string{"10.1.2.3:443", "[::ffff:10.1.2.3]", "[fe80::1%eth0]:443", "[10.0.0.1]", "::1", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		addr, ok := ParseAddr(raw)
		if !ok {
			if addr.IsValid() {
				t.Fatalf("ParseAddr(%q) returned valid %v with ok=false", raw, addr)
			}
			return
		}
		if !addr.IsValid() || addr.Zone() != "" || addr.Is4In6() {
			t.Fatalf("ParseAddr(%q) = %v: want a valid, zone-less, unmapped address", raw, addr)
		}
	})
}
