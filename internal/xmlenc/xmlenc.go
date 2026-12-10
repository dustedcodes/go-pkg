// Package xmlenc holds the XML serialization shared by the feed and sitemap
// packages (http/atom, http/rss, http/sitemap), so header and indentation
// handling lives in one place.
package xmlenc

import (
	"bytes"
	"encoding/xml"
)

// Marshal encodes v as XML. When indent is true the output is indented with
// two spaces; when header is true it is prefixed with xml.Header.
func Marshal(v any, indent, header bool) ([]byte, error) {
	var buf bytes.Buffer
	if header {
		buf.WriteString(xml.Header)
	}
	enc := xml.NewEncoder(&buf)
	if indent {
		enc.Indent("", "  ")
	}
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
