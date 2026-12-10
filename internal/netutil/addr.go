package netutil

import (
	"net/netip"
	"strings"
)

// ParseAddr trims whitespace and parses a bare IP, bracketed IPv6 ("[::1]"), or host:port
// ("[::1]:443", "10.0.0.1:80") into an unmapped netip.Addr without an IPv6 zone. It returns
// (addr, true) on success or (netip.Addr{}, false) if raw is not a valid address.
func ParseAddr(raw string) (netip.Addr, bool) {
	host := strings.TrimSpace(raw)
	if host == "" {
		return netip.Addr{}, false
	}
	if ap, err := netip.ParseAddrPort(host); err == nil {
		return plainAddr(ap.Addr())
	}
	if inner, ok := strings.CutPrefix(host, "["); ok {
		inner, ok = strings.CutSuffix(inner, "]")
		// Brackets are only valid around IPv6 literals, whose text always contains ':'.
		if !ok || !strings.Contains(inner, ":") {
			return netip.Addr{}, false
		}
		return parseBareAddr(inner)
	}
	return parseBareAddr(host)
}

// parseBareAddr parses an IP address without port or brackets via plainAddr.
func parseBareAddr(s string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return plainAddr(addr)
}

// plainAddr rejects addresses with an IPv6 zone and unmaps IPv4-mapped IPv6 addresses
// (::ffff:10.0.0.1 becomes 10.0.0.1) so they compare equal to their native IPv4 form.
func plainAddr(addr netip.Addr) (netip.Addr, bool) {
	if !addr.IsValid() || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}
