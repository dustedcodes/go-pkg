package netutil

import "strings"

// StripPort removes a trailing ":port" from an HTTP host such as "example.com:8080" or
// "[::1]:8080", keeping IPv6 brackets ("[::1]"). Hosts without a port are returned unchanged.
func StripPort(host string) string {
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

// NormalizeHost trims surrounding whitespace and lowercases host for case-insensitive matching.
func NormalizeHost(host string) string {
	return strings.ToLower(strings.TrimSpace(host))
}

// LookupHost looks up the request host reqHost in m, whose keys must be normalized with
// NormalizeHost. An exact match (including any port) wins; otherwise, when reqHost carries
// a port, its port-less form is looked up so that an entry configured without a port
// ("example.com") matches requests on any port ("example.com:8080"). Entries configured
// with a port only match requests on that exact port.
func LookupHost[V any](m map[string]V, reqHost string) (V, bool) {
	host := NormalizeHost(reqHost)
	if v, ok := m[host]; ok {
		return v, true
	}
	if bare := StripPort(host); bare != host {
		if v, ok := m[bare]; ok {
			return v, true
		}
	}
	var zero V
	return zero, false
}
