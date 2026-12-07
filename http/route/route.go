// Package route provides lightweight URL path routing helpers.
package route

import (
	"path"
	"strings"
)

// ShiftPath cleans p and splits off its first path component.
// Head will never contain a slash and tail will always be a rooted path without a trailing slash.
func ShiftPath(p string) (head, tail string) {
	cleaned := path.Clean("/" + p)
	i := strings.Index(cleaned[1:], "/") + 1
	if i <= 0 {
		return cleaned[1:], "/"
	}
	return cleaned[1:i], cleaned[i:]
}
