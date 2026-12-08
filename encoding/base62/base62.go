// Package base62 provides case-sensitive Base62 integer encoding and decoding (0-9, A-Z, a-z).
package base62

import (
	"errors"
	"fmt"
	"math"
)

const (
	alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	base     = 62
)

var (
	// ErrEmptyInput indicates that an empty string was passed to a Decode function.
	ErrEmptyInput = errors.New("base62: empty input")
	// ErrInvalidInput indicates that the input contains invalid syntax or characters.
	ErrInvalidInput = errors.New("base62: invalid input")
	// ErrOverflow indicates that the decoded value exceeds the target integer type bounds.
	ErrOverflow = errors.New("base62: integer overflow")
)

// EncodeToString encodes an integer into a Base62 string (0-9, A-Z, a-z).
func EncodeToString(num int) string {
	return EncodeInt64(int64(num))
}

// EncodeInt64 encodes a signed 64-bit integer into a Base62 string (0-9, A-Z, a-z).
func EncodeInt64(num int64) string {
	if num == 0 {
		return "0"
	}

	negative := num < 0
	var n uint64
	if negative {
		//nolint:gosec // num < 0 so -(num+1) is guaranteed non-negative.
		n = uint64(-(num + 1)) + 1
	} else {
		n = uint64(num)
	}

	var buf [16]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = alphabet[n%base]
		n /= base
	}
	if negative {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

// EncodeUint64 encodes an unsigned 64-bit integer into a Base62 string (0-9, A-Z, a-z).
func EncodeUint64(num uint64) string {
	if num == 0 {
		return "0"
	}

	var buf [16]byte
	i := len(buf)
	for num > 0 {
		i--
		buf[i] = alphabet[num%base]
		num /= base
	}
	return string(buf[i:])
}

// Decode decodes a case-sensitive Base62 string (0-9, A-Z, a-z) into an integer.
// It returns an error wrapping ErrEmptyInput, ErrInvalidInput, or ErrOverflow on failure.
func Decode(str string) (int, error) {
	v, err := decodeSigned(str, uint64(math.MaxInt))
	if err != nil {
		return 0, err
	}
	return int(v), nil
}

// DecodeInt64 decodes a case-sensitive Base62 string (0-9, A-Z, a-z) into a signed 64-bit integer.
func DecodeInt64(str string) (int64, error) {
	return decodeSigned(str, uint64(math.MaxInt64))
}

// DecodeUint64 decodes a case-sensitive Base62 string (0-9, A-Z, a-z) into an unsigned 64-bit integer.
func DecodeUint64(str string) (uint64, error) {
	if str == "" {
		return 0, ErrEmptyInput
	}
	return decodeUnsigned(str, math.MaxUint64)
}

func decodeSigned(str string, maxPos uint64) (int64, error) {
	if str == "" {
		return 0, ErrEmptyInput
	}

	negative := false
	start := 0
	if str[0] == '-' {
		negative = true
		start = 1
		if len(str) == 1 {
			return 0, ErrInvalidInput
		}
	}

	limit := maxPos
	if negative {
		limit = maxPos + 1
	}

	acc, err := decodeUnsigned(str[start:], limit)
	if err != nil {
		return 0, err
	}

	if negative {
		if acc == maxPos+1 {
			//nolint:gosec // maxPos is either math.MaxInt or math.MaxInt64, so -int64(maxPos)-1 is valid.
			return -int64(maxPos) - 1, nil
		}
		//nolint:gosec // acc <= maxPos fits in signed int64.
		return -int64(acc), nil
	}
	//nolint:gosec // acc <= maxPos fits in signed int64.
	return int64(acc), nil
}

func decodeUnsigned(str string, limit uint64) (uint64, error) {
	var acc uint64
	for i := range len(str) {
		c := str[i]
		var digit uint64
		switch {
		case c >= '0' && c <= '9':
			digit = uint64(c - '0')
		case c >= 'A' && c <= 'Z':
			digit = uint64(c-'A') + 10
		case c >= 'a' && c <= 'z':
			digit = uint64(c-'a') + 36
		default:
			return 0, fmt.Errorf("%w: character %q", ErrInvalidInput, c)
		}

		if acc > (limit-digit)/base {
			return 0, ErrOverflow
		}
		acc = acc*base + digit
	}
	return acc, nil
}

// DecodeToInt decodes a Base62 string into an integer, returning 0 on invalid input.
//
// Deprecated: Use Decode instead so invalid inputs and overflow errors are not silently masked as 0.
func DecodeToInt(str string) int {
	v, err := Decode(str)
	if err != nil {
		return 0
	}
	return v
}
