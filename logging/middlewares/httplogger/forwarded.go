package httplogger

import (
	"strings"
)

// ForwardedElement represents a single element in a Forwarded header.
type ForwardedElement struct {
	By    string
	For   string
	Host  string
	Proto string
}

// splitRespectingQuotes splits s on sep while ignoring separators inside double-quoted strings.
func splitRespectingQuotes(s string, sep byte) []string {
	var parts []string
	start := 0
	inQuotes := false
	escaped := false

	for i := range len(s) {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuotes {
			escaped = true
			continue
		}
		if c == '"' {
			inQuotes = !inQuotes
			continue
		}
		if c == sep && !inQuotes {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func unquoteForwardedValue(v string) string {
	if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
		return v
	}
	inner := v[1 : len(v)-1]
	if !strings.ContainsRune(inner, '\\') {
		return inner
	}
	var sb strings.Builder
	sb.Grow(len(inner))
	escaped := false
	for i := range len(inner) {
		c := inner[i]
		if escaped {
			sb.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		sb.WriteByte(c)
	}
	return sb.String()
}

// ParseForwarded parses the Forwarded header as defined in RFC 7239.
// It returns a slice of ForwardedElement, one for each element in the header.
func ParseForwarded(header string) []ForwardedElement {
	var elements []ForwardedElement

	if header == "" {
		return elements
	}

	// Split by comma (outside quotes) to get individual elements.
	for _, part := range splitRespectingQuotes(header, ',') {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		elem := ForwardedElement{}

		// Split by semicolon (outside quotes) to get parameters.
		for _, param := range splitRespectingQuotes(part, ';') {
			param = strings.TrimSpace(param)
			if param == "" {
				continue
			}

			key, value, found := strings.Cut(param, "=")
			if !found {
				continue
			}

			key = strings.ToLower(strings.TrimSpace(key))
			value = unquoteForwardedValue(strings.TrimSpace(value))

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
		elements = append(elements, elem)
	}

	return elements
}
