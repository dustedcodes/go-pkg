// Package base62 provides Base62 integer encoding and decoding (0-9, A-Z, a-z).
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

// EncodeToString encodes an integer into a Base62 string (0-9, A-Z, a-z).
func EncodeToString(num int) string {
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

// Decode decodes a Base62 string into an integer.
// It returns an error if str is empty, contains invalid characters, or overflows int.
func Decode(str string) (int, error) {
	if str == "" {
		return 0, errors.New("base62: empty input")
	}

	negative := false
	start := 0
	if str[0] == '-' {
		negative = true
		start = 1
		if len(str) == 1 {
			return 0, errors.New("base62: invalid input")
		}
	}

	var limit uint64
	if negative {
		limit = uint64(math.MaxInt) + 1
	} else {
		limit = uint64(math.MaxInt)
	}

	var acc uint64
	for i := start; i < len(str); i++ {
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
			return 0, fmt.Errorf("base62: invalid character %q", c)
		}

		if acc > (limit-digit)/base {
			return 0, errors.New("base62: integer overflow")
		}
		acc = acc*base + digit
	}

	if negative {
		if acc == uint64(math.MaxInt)+1 {
			return math.MinInt, nil
		}
		return -int(acc), nil
	}
	return int(acc), nil
}

// DecodeToInt decodes a Base62 string into an integer, returning 0 on invalid input.
// Prefer Decode when error handling is needed.
func DecodeToInt(str string) int {
	v, err := Decode(str)
	if err != nil {
		return 0
	}
	return v
}
