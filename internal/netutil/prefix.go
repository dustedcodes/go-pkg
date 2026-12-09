// Package netutil provides shared internal network address and CIDR parsing helpers.
package netutil

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

var (
	// ErrEmptyEntry indicates that an IP or CIDR string is empty after trimming.
	ErrEmptyEntry = errors.New("netutil: empty IP or CIDR entry")
	// ErrInvalidCIDR indicates that a CIDR prefix string could not be parsed.
	ErrInvalidCIDR = errors.New("netutil: invalid CIDR prefix")
	// ErrInvalidIP indicates that an IP address string could not be parsed.
	ErrInvalidIP = errors.New("netutil: invalid IP address")
)

// NormalizePrefix masks p and converts IPv4-mapped IPv6 prefixes (e.g., ::ffff:10.0.0.0/104)
// into native IPv4 prefixes (10.0.0.0/8) so they match unmapped IPv4 addresses.
func NormalizePrefix(p netip.Prefix) netip.Prefix {
	if !p.IsValid() {
		return netip.Prefix{}
	}
	p = p.Masked()
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
	}
	return p
}

// NormalizePrefixes returns a newly allocated slice containing each valid prefix in
// prefixes normalized via NormalizePrefix, dropping invalid entries.
func NormalizePrefixes(prefixes []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(prefixes))
	for _, p := range prefixes {
		if n := NormalizePrefix(p); n.IsValid() {
			out = append(out, n)
		}
	}
	return out
}

// ParseAddr trims whitespace and parses a bare IP, bracketed IPv6 ("[::1]"), or host:port
// ("[::1]:443", "10.0.0.1:80") into an unmapped netip.Addr without an IPv6 zone. It returns
// (addr, true) on success or (netip.Addr{}, false) if raw is not a valid address.
func ParseAddr(raw string) (netip.Addr, bool) {
	host := strings.TrimSpace(raw)
	if host == "" {
		return netip.Addr{}, false
	}
	if ap, err := netip.ParseAddrPort(host); err == nil {
		if ap.Addr().Zone() != "" {
			return netip.Addr{}, false
		}
		return ap.Addr().Unmap(), true
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		addr, err := netip.ParseAddr(host[1 : len(host)-1])
		if err != nil || !addr.Is6() || addr.Zone() != "" {
			return netip.Addr{}, false
		}
		return addr.Unmap(), true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// ParsePrefix parses a single CIDR prefix (e.g., "10.0.0.0/8", "::ffff:10.0.0.0/104")
// or bare IP address (e.g., "127.0.0.1", "::1") into a normalized netip.Prefix.
// Returns ErrEmptyEntry, ErrInvalidCIDR, or ErrInvalidIP without echoing the raw input string.
func ParsePrefix(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, ErrEmptyEntry
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, ErrInvalidCIDR
		}
		return NormalizePrefix(p), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, ErrInvalidIP
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// IsValidHost reports whether host is a syntactically valid HTTP host or host:port
// suitable for URL construction (no scheme, path, query, fragment, userinfo, percent-encoding,
// whitespace, or non-ASCII / control characters; non-empty hostname; optional uint16 port).
func IsValidHost(host string) bool {
	if host == "" {
		return false
	}
	for i := range len(host) {
		if host[i] <= 0x20 || host[i] >= 0x7f {
			return false
		}
	}
	if strings.Contains(host, "://") || strings.ContainsAny(host, `/\?#@%`) {
		return false
	}
	u, err := url.Parse("https://" + host)
	if err != nil || u.Host != host || u.Hostname() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return false
	}
	if p := u.Port(); p != "" {
		if _, err := strconv.ParseUint(p, 10, 16); err != nil {
			return false
		}
	}
	return true
}
