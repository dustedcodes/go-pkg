// Package base36 provides Base36 integer encoding and decoding (0-9, A-Z).
package base36

import (
	"fmt"
	"strconv"
	"strings"
)

// EncodeToString encodes an integer into an uppercase Base36 string (0-9, A-Z).
func EncodeToString(num int) string {
	return EncodeInt64(int64(num))
}

// EncodeInt64 encodes a signed 64-bit integer into an uppercase Base36 string (0-9, A-Z).
func EncodeInt64(num int64) string {
	return strings.ToUpper(strconv.FormatInt(num, 36))
}

// EncodeUint64 encodes an unsigned 64-bit integer into an uppercase Base36 string (0-9, A-Z).
func EncodeUint64(num uint64) string {
	return strings.ToUpper(strconv.FormatUint(num, 36))
}

// Decode decodes a case-insensitive Base36 string into an integer.
// It returns an error if str is empty, contains invalid characters, or overflows int.
func Decode(str string) (int, error) {
	v, err := strconv.ParseInt(str, 36, 0)
	if err != nil {
		return 0, fmt.Errorf("base36: invalid input: %w", err)
	}
	return int(v), nil
}

// DecodeInt64 decodes a case-insensitive Base36 string into a signed 64-bit integer.
func DecodeInt64(str string) (int64, error) {
	v, err := strconv.ParseInt(str, 36, 64)
	if err != nil {
		return 0, fmt.Errorf("base36: invalid input: %w", err)
	}
	return v, nil
}

// DecodeUint64 decodes a case-insensitive Base36 string into an unsigned 64-bit integer.
func DecodeUint64(str string) (uint64, error) {
	v, err := strconv.ParseUint(str, 36, 64)
	if err != nil {
		return 0, fmt.Errorf("base36: invalid input: %w", err)
	}
	return v, nil
}

// DecodeToInt decodes a Base36 string into an integer, returning 0 on invalid input.
//
// Deprecated: Use Decode instead so invalid inputs and overflow errors are not silently masked as 0.
func DecodeToInt(str string) int {
	v, err := Decode(str)
	if err != nil {
		return 0
	}
	return v
}
