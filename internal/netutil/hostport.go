package netutil

import (
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// SplitHostPort splits an HTTP host or network address of the form "host",
// "host:port", "[ipv6]", "[ipv6]:port", a bare IPv6 address, or ":port" into
// its host and port, for logging rather than validation. IP hosts are
// unmapped (::ffff:10.0.0.1 becomes 10.0.0.1). The host is "" when it is
// missing or malformed; the port is -1 when it is missing or not a valid port.
func SplitHostPort(hostport string) (host string, port int) {
	if hostport == "" {
		return "", -1
	}

	// Bare IPv4 or IPv6 addresses without a port (e.g. a RemoteAddr rewritten by a proxy).
	if addr, err := netip.ParseAddr(hostport); err == nil {
		return addr.Unmap().String(), -1
	}

	// Brackets are only valid around IPv6 literals.
	if inner, ok := strings.CutPrefix(hostport, "["); ok {
		inner, ok = strings.CutSuffix(inner, "]")
		if ok {
			if addr, err := netip.ParseAddr(inner); err == nil && addr.Is6() {
				return addr.Unmap().String(), -1
			}
			return "", -1
		}
	}

	if !strings.Contains(hostport, ":") {
		return hostport, -1
	}

	h, pStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return "", -1
	}
	if strings.HasPrefix(hostport, "[") {
		addr, parseErr := netip.ParseAddr(h)
		if parseErr != nil || !addr.Is6() {
			return "", -1
		}
	}
	if addr, parseErr := netip.ParseAddr(h); parseErr == nil {
		h = addr.Unmap().String()
	}
	p, err := strconv.ParseUint(pStr, 10, 16)
	if err != nil {
		return h, -1
	}
	return h, int(p)
}
