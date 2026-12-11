package netutil

import (
	"errors"
	"net/netip"
	"strings"
)

// ParsePrefix's errors are unexported reasons without a package prefix: public packages
// wrap them under their own sentinel (e.g. proxy.ErrInvalidPrefix), so the message reads
// "proxy: invalid trusted proxy entry at index 1: invalid CIDR prefix".
var (
	errEmptyEntry  = errors.New("empty entry")
	errInvalidCIDR = errors.New("invalid CIDR prefix")
	errInvalidIP   = errors.New("invalid IP address")
)

// ParsePrefix parses a single CIDR prefix (e.g., "10.0.0.0/8", "::ffff:10.0.0.0/104")
// or bare IP address (e.g., "127.0.0.1", "::1") into a normalized netip.Prefix.
// Errors describe the reason without echoing the raw input string.
func ParsePrefix(raw string) (netip.Prefix, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Prefix{}, errEmptyEntry
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, errInvalidCIDR
		}
		return NormalizePrefix(p), nil
	}
	addr, ok := parseBareAddr(s)
	if !ok {
		return netip.Prefix{}, errInvalidIP
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// NormalizePrefix masks p and converts IPv4-mapped IPv6 prefixes (e.g., ::ffff:10.0.0.0/104)
// into native IPv4 prefixes (10.0.0.0/8) so they match unmapped IPv4 addresses.
// An invalid p yields the zero netip.Prefix.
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
