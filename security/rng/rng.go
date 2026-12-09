// Package rng provides cryptographically secure random generation helpers.
package rng

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
)

var (
	// ErrInvalidLength indicates that a negative length was passed to Bytes, Hex, or Base64URL.
	ErrInvalidLength = errors.New("rng: length must be non-negative")
	// ErrInvalidMax indicates that a non-positive maxVal was passed to Int.
	ErrInvalidMax = errors.New("rng: max must be positive")
	// ErrRandom indicates that the operating system's random source failed.
	ErrRandom = errors.New("rng: failed to generate random data")
)

// Bytes generates a cryptographically secure random byte slice of the given length.
// It returns an error if length is negative.
func Bytes(length int) ([]byte, error) {
	if length < 0 {
		return nil, fmt.Errorf("%w, got %d", ErrInvalidLength, length)
	}
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("%w (%d bytes): %w", ErrRandom, length, err)
	}
	return b, nil
}

// Hex generates byteLen cryptographically secure random bytes encoded as lowercase hex.
func Hex(byteLen int) (string, error) {
	b, err := Bytes(byteLen)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Base64URL generates byteLen cryptographically secure random bytes encoded as
// unpadded URL-safe Base64 (RFC 4648).
func Base64URL(byteLen int) (string, error) {
	b, err := Bytes(byteLen)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Int returns a cryptographically secure uniform random integer in [0, maxVal).
// It returns an error if maxVal <= 0.
func Int(maxVal int) (int, error) {
	if maxVal <= 0 {
		return 0, fmt.Errorf("%w, got %d", ErrInvalidMax, maxVal)
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxVal)))
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrRandom, err)
	}
	return int(n.Int64()), nil
}
