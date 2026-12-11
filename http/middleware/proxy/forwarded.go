package proxy

import (
	"net/netip"
	"strings"
)

// ForwardedElement represents a single element in a Forwarded header (RFC 7239).
// All values are unvalidated client- or proxy-supplied input with surrounding
// quotes removed; empty fields were not present in the element.
type ForwardedElement struct {
	// By is the "by" parameter: the interface where the request came in to the proxy.
	By string
	// For is the "for" parameter: the client that initiated the request.
	For string
	// Host is the "host" parameter: the original Host request header.
	Host string
	// Proto is the "proto" parameter: the original protocol (e.g. "http" or "https").
	Proto string
}

func isOWS(c byte) bool {
	return c == ' ' || c == '\t'
}

// ParseForwarded parses the Forwarded header as defined in RFC 7239.
// It returns a slice of ForwardedElement, one for each valid element in the header.
// Malformed headers with unclosed or misplaced quotes return nil so a crafted client
// value cannot flip quoting state across subsequent proxy-appended elements.
func ParseForwarded(header string) []ForwardedElement {
	if header == "" {
		return nil
	}

	var elements []ForwardedElement
	n := len(header)
	i := 0

	for i < n {
		for i < n && isOWS(header[i]) {
			i++
		}
		if i >= n {
			break
		}

		var elem ForwardedElement
		hasParam := false

		for i < n {
			for i < n && isOWS(header[i]) {
				i++
			}
			if i >= n {
				break
			}
			if header[i] == ',' {
				i++
				break
			}
			if header[i] == ';' {
				i++
				continue
			}

			// Scan parameter name until '=', ';', or ','. Quotes are never valid in keys.
			keyStart := i
			for i < n && header[i] != '=' && header[i] != ';' && header[i] != ',' {
				if header[i] == '"' {
					return nil
				}
				i++
			}
			if i >= n || header[i] != '=' {
				if i < n && header[i] == ';' {
					i++
					continue
				}
				if i < n && header[i] == ',' {
					i++
					break
				}
				break
			}

			key := strings.ToLower(strings.TrimSpace(header[keyStart:i]))
			i++ // skip '='
			for i < n && isOWS(header[i]) {
				i++
			}

			var value string
			if i < n && header[i] == '"' {
				// Quoted-string value per RFC 7239 / RFC 9110.
				i++ // skip opening '"'
				var sb strings.Builder
				closed := false
				for i < n {
					c := header[i]
					if c == '\\' {
						if i+1 >= n {
							return nil
						}
						sb.WriteByte(header[i+1])
						i += 2
						continue
					}
					if c == '"' {
						i++ // skip closing '"'
						closed = true
						break
					}
					sb.WriteByte(c)
					i++
				}
				if !closed {
					return nil
				}
				for i < n && isOWS(header[i]) {
					i++
				}
				if i < n && header[i] != ';' && header[i] != ',' {
					return nil
				}
				value = sb.String()
			} else {
				valStart := i
				for i < n && header[i] != ';' && header[i] != ',' {
					if header[i] == '"' {
						return nil
					}
					i++
				}
				value = strings.TrimSpace(header[valStart:i])
			}

			if key != "" {
				hasParam = true
				switch key {
				case "by":
					elem.By = value
				case "for":
					elem.For = value
				case "host":
					elem.Host = value
				case "proto":
					elem.Proto = value
				}
			}

			if i < n {
				if header[i] == ';' {
					i++
					continue
				}
				if header[i] == ',' {
					i++
					break
				}
			}
		}

		if hasParam {
			elements = append(elements, elem)
		}
	}

	return elements
}

func parseAllForwarded(values []string) []ForwardedElement {
	var all []ForwardedElement
	for _, v := range values {
		all = append(all, ParseForwarded(v)...)
	}
	return all
}

// trustedForwardedSuffix returns the rightmost contiguous slice of elements that were
// appended by trusted proxies, assuming the immediate TCP peer has already been verified.
// Starting from the rightmost element (appended by the immediate peer), it steps left
// only while the current element's "for" parameter is a trusted proxy IP and at most
// maxHops total elements are included (maxHops < 0 means unbounded).
//
// Every element strictly to the left of the returned slice may have been supplied by an
// untrusted client and must not be used for client IP, host, or protocol extraction.
func trustedForwardedSuffix(
	elements []ForwardedElement,
	trustedProxies []netip.Prefix,
	maxHops int,
) []ForwardedElement {
	if len(elements) == 0 || maxHops == 0 {
		return nil
	}
	idx := len(elements) - 1
	for hops := 1; idx > 0 && (maxHops < 0 || hops < maxHops); hops++ {
		f := strings.TrimSpace(elements[idx].For)
		if f == "" || !isTrustedPeer(f, trustedProxies) {
			break
		}
		idx--
	}
	return elements[idx:]
}

// forwardedValues extracts the outermost trusted proxy's for, host, and proto values
// from a slice returned by trustedForwardedSuffix.
func forwardedValues(trusted []ForwardedElement) (clientFor, host, proto string) {
	for _, elem := range trusted {
		if clientFor == "" {
			clientFor = strings.TrimSpace(elem.For)
		}
		if host == "" {
			host = strings.TrimSpace(elem.Host)
		}
		if proto == "" {
			proto = strings.TrimSpace(elem.Proto)
		}
		if clientFor != "" && host != "" && proto != "" {
			break
		}
	}
	return clientFor, host, proto
}
