// Package pkcs7 implements PKCS#7 padding and constant-time unpadding (RFC 5652).
package pkcs7

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
)

var (
	// ErrInvalidPadding indicates that PKCS#7 padding bytes or input length are malformed.
	ErrInvalidPadding = errors.New("pkcs7: invalid padding")
	// ErrInvalidBlockSize indicates that blockSize is outside the valid range [1, 255].
	ErrInvalidBlockSize = errors.New("pkcs7: invalid block size")
)

// Pad adds PKCS#7 padding to data for a given blockSize (1..255).
// It always returns a newly allocated slice and does not mutate data.
func Pad(data []byte, blockSize int) ([]byte, error) {
	if blockSize < 1 || blockSize > 255 {
		return nil, fmt.Errorf("%w: %d", ErrInvalidBlockSize, blockSize)
	}

	padLen := blockSize - (len(data) % blockSize)
	//nolint:gosec // padLen is guaranteed to be within [1, 255] after blockSize validation.
	padByte := byte(padLen)

	out := make([]byte, len(data)+padLen)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = padByte
	}

	return out, nil
}

// Unpad validates and removes PKCS#7 padding from data in constant time.
// It returns a freshly cloned slice so mutations do not alias data.
func Unpad(data []byte, blockSize int) ([]byte, error) {
	if blockSize < 1 || blockSize > 255 {
		return nil, fmt.Errorf("%w: %d", ErrInvalidBlockSize, blockSize)
	}
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, fmt.Errorf("%w: invalid data length %d", ErrInvalidPadding, len(data))
	}

	padByte := data[len(data)-1]
	padLen := int(padByte)

	// Validate 1 <= padLen <= blockSize in constant time.
	// Because len(data) > 0 and len(data)%blockSize == 0, padLen <= blockSize guarantees padLen <= len(data).
	valid := subtle.ConstantTimeLessOrEq(1, padLen) &
		subtle.ConstantTimeLessOrEq(padLen, blockSize)

	// Inspect the entire final block in constant time to avoid padding oracle leaks.
	checkLen := min(blockSize, len(data))
	start := len(data) - checkLen
	for i := range checkLen {
		posFromEnd := checkLen - i
		inPad := subtle.ConstantTimeLessOrEq(posFromEnd, padLen)
		byteEq := subtle.ConstantTimeByteEq(data[start+i], padByte)
		valid &= (^inPad & 1) | byteEq
	}

	if valid != 1 {
		return nil, ErrInvalidPadding
	}

	return bytes.Clone(data[:len(data)-padLen]), nil
}
