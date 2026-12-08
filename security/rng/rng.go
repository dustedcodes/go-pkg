// Package rng provides cryptographically secure random generation helpers.
package rng

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"
)

// Bytes generates a cryptographically secure random byte slice of the given length.
// It returns an error if length is negative.
func Bytes(length int) ([]byte, error) {
	if length < 0 {
		return nil, fmt.Errorf("rng: length must be non-negative, got %d", length)
	}
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("failed to generate %d random bytes: %w", length, err)
	}
	return b, nil
}

// GenerateBytes generates a cryptographically secure random byte slice of the given length.
// It panics if length is negative. Prefer Bytes when error handling is desired.
func GenerateBytes(length int) []byte {
	b, err := Bytes(length)
	if err != nil {
		panic(err.Error())
	}
	return b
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
		return 0, fmt.Errorf("rng: max must be positive, got %d", maxVal)
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxVal)))
	if err != nil {
		return 0, fmt.Errorf("rng: failed to generate random integer: %w", err)
	}
	return int(n.Int64()), nil
}
