package httplogger

import (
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
