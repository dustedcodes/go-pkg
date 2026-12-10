package netutil

import (
	"net/url"
	"strconv"
	"strings"
)

// NormalizeHost trims surrounding whitespace and lowercases host for case-insensitive matching.
func NormalizeHost(host string) string {
	return strings.ToLower(strings.TrimSpace(host))
}

// MatchHost finds the entry for the request host reqHost in m, whose keys must be normalized
// with NormalizeHost. It performs no DNS resolution. An exact match (including any port) wins;
// otherwise, when reqHost carries a port, its port-less form is looked up so that an entry
// configured without a port ("example.com") matches requests on any port ("example.com:8080").
// Entries configured with a port only match requests on that exact port.
func MatchHost[V any](m map[string]V, reqHost string) (V, bool) {
	host := NormalizeHost(reqHost)
	if v, ok := m[host]; ok {
		return v, true
	}
	if bare := stripPort(host); bare != host {
		if v, ok := m[bare]; ok {
			return v, true
		}
	}
	var zero V
	return zero, false
}

// IsValidHost reports whether host is a syntactically valid HTTP host or host:port
// suitable for URL construction (no scheme, path, query, fragment, userinfo, percent-encoding,
// whitespace, or non-ASCII / control characters; non-empty hostname; optional non-empty
// uint16 port).
func IsValidHost(host string) bool {
	if host == "" {
		return false
	}
	for i := range len(host) {
		if host[i] <= 0x20 || host[i] >= 0x7f {
			return false
		}
	}
	// A trailing ':' is an empty port ("example.com:", "[::1]:"); no valid hostname ends in ':'.
	if strings.HasSuffix(host, ":") || strings.Contains(host, "://") || strings.ContainsAny(host, `/\?#@%`) {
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

// stripPort removes a trailing ":port" from an HTTP host such as "example.com:8080" or
// "[::1]:8080", keeping IPv6 brackets ("[::1]"). Hosts without a port are returned unchanged.
func stripPort(host string) string {
	if strings.HasPrefix(host, "[") {
		if end := strings.LastIndexByte(host, ']'); end >= 0 {
			return host[:end+1]
		}
		return host
	}
	if i := strings.IndexByte(host, ':'); i >= 0 && strings.LastIndexByte(host, ':') == i {
		return host[:i]
	}
	return host
}
