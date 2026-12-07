// Package base36 provides Base36 integer encoding and decoding (0-9, A-Z).
package base36

import (
	"fmt"
	"strconv"
	"strings"
)

// EncodeToString encodes an integer into an uppercase Base36 string (0-9, A-Z).
func EncodeToString(num int) string {
	return strings.ToUpper(strconv.FormatInt(int64(num), 36))
}

// Decode decodes a case-insensitive Base36 string into an integer.
// It returns an error if str is empty, contains invalid characters, or overflows int.
func Decode(str string) (int, error) {
	v, err := strconv.ParseInt(str, 36, 0)
	if err != nil {
		return 0, fmt.Errorf("base36: invalid input %q: %w", str, err)
	}
	return int(v), nil
}

// DecodeToInt decodes a Base36 string into an integer, returning 0 on invalid input.
// Prefer Decode when error handling is needed.
func DecodeToInt(str string) int {
	v, err := Decode(str)
	if err != nil {
		return 0
	}
	return v
}
