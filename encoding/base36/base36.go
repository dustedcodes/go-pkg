// Package base36 provides Base36 integer encoding and decoding (0-9, A-Z).
package base36

import (
	"errors"
	"strconv"
	"strings"
)

var (
	// ErrEmptyInput indicates that an empty string was passed to a Decode function.
	ErrEmptyInput = errors.New("base36: empty input")
	// ErrInvalidInput indicates that the input contains invalid syntax or characters.
	ErrInvalidInput = errors.New("base36: invalid input")
	// ErrOverflow indicates that the decoded value exceeds the target integer type bounds.
	ErrOverflow = errors.New("base36: integer overflow")
)

func classifyParseError(str string, err error) error {
	if str == "" {
		return ErrEmptyInput
	}
	if errors.Is(err, strconv.ErrRange) {
		return ErrOverflow
	}
	return ErrInvalidInput
}

// Encode encodes an integer into an uppercase Base36 string (0-9, A-Z).
func Encode(num int) string {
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
// It returns ErrEmptyInput, ErrInvalidInput, or ErrOverflow without echoing raw input.
func Decode(str string) (int, error) {
	if str == "" {
		return 0, ErrEmptyInput
	}
	if strings.HasPrefix(str, "+") {
		return 0, ErrInvalidInput
	}
	v, err := strconv.ParseInt(str, 36, 0)
	if err != nil {
		return 0, classifyParseError(str, err)
	}
	return int(v), nil
}

// DecodeInt64 decodes a case-insensitive Base36 string into a signed 64-bit integer.
// It returns ErrEmptyInput, ErrInvalidInput, or ErrOverflow without echoing raw input.
func DecodeInt64(str string) (int64, error) {
	if str == "" {
		return 0, ErrEmptyInput
	}
	if strings.HasPrefix(str, "+") {
		return 0, ErrInvalidInput
	}
	v, err := strconv.ParseInt(str, 36, 64)
	if err != nil {
		return 0, classifyParseError(str, err)
	}
	return v, nil
}

// DecodeUint64 decodes a case-insensitive Base36 string into an unsigned 64-bit integer.
// It returns ErrEmptyInput, ErrInvalidInput, or ErrOverflow without echoing raw input.
func DecodeUint64(str string) (uint64, error) {
	v, err := strconv.ParseUint(str, 36, 64)
	if err != nil {
		return 0, classifyParseError(str, err)
	}
	return v, nil
}
