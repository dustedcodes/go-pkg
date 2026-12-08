// Package netutil provides shared internal network parsing helpers.
package netutil

import (
	"errors"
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

// ParsePrefix parses a single CIDR prefix (e.g., "10.0.0.0/8") or bare IP address
// (e.g., "127.0.0.1", "::1") into a normalized netip.Prefix.
// Returned errors never echo the raw input string.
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
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, ErrInvalidIP
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
