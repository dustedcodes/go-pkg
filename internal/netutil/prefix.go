// Package netutil provides shared internal network address and CIDR parsing helpers.
package netutil

import (
	"errors"
	"net"
	"net/netip"
	"strings"
)

var (
	// ErrEmptyEntry indicates that an IP or CIDR string is empty after trimming.
	ErrEmptyEntry = errors.New("empty IP or CIDR entry")
	// ErrInvalidCIDR indicates that a CIDR prefix string could not be parsed.
	ErrInvalidCIDR = errors.New("invalid CIDR prefix")
	// ErrInvalidIP indicates that an IP address string could not be parsed.
	ErrInvalidIP = errors.New("invalid IP address")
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

// ParseAddr trims whitespace and parses a bare IP, bracketed IPv6 ("[::1]"), or host:port
// ("[::1]:443", "10.0.0.1:80") into an unmapped netip.Addr. It returns (addr, true) on success
// or (netip.Addr{}, false) if raw is not a valid address.
func ParseAddr(raw string) (netip.Addr, bool) {
	host := strings.TrimSpace(raw)
	if host == "" {
		return netip.Addr{}, false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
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
	if err != nil {
		return netip.Prefix{}, ErrInvalidIP
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
