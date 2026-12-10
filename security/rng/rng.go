// Package rng provides cryptographically secure random generation helpers backed by
// crypto/rand.
//
// The functions only fail for invalid arguments. Since Go 1.24, crypto/rand never returns
// an error: if the operating system's random source fails, the program crashes
// irrecoverably instead of continuing with weak randomness.
package rng

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
)

var (
	// ErrInvalidLength indicates that a negative length was passed to Bytes, Hex, or Base64URL.
	ErrInvalidLength = errors.New("rng: length must be non-negative")
	// ErrInvalidBound indicates that a non-positive upper bound was passed to IntN.
	ErrInvalidBound = errors.New("rng: bound must be positive")
)

// Bytes returns n cryptographically secure random bytes.
// It returns an error wrapping ErrInvalidLength if n is negative.
func Bytes(n int) ([]byte, error) {
	if n < 0 {
		return nil, fmt.Errorf("%w, got %d", ErrInvalidLength, n)
	}
	b := make([]byte, n)
	read(b)
	return b, nil
}

// Hex returns n cryptographically secure random bytes encoded as lowercase hex
// (2n characters). It returns an error wrapping ErrInvalidLength if n is negative.
func Hex(n int) (string, error) {
	b, err := Bytes(n)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Base64URL returns n cryptographically secure random bytes encoded as unpadded URL-safe
// Base64 (RFC 4648 §5). It returns an error wrapping ErrInvalidLength if n is negative.
func Base64URL(n int) (string, error) {
	b, err := Bytes(n)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// IntN returns a cryptographically secure, uniformly distributed random integer in [0, n)
// without modulo bias. It returns an error wrapping ErrInvalidBound if n <= 0.
func IntN(n int) (int, error) {
	if n <= 0 {
		return 0, fmt.Errorf("%w, got %d", ErrInvalidBound, n)
	}
	bound := uint64(n)
	// Accept only values below the largest multiple of bound that fits in a uint64, so
	// every residue modulo bound is equally likely. Rejection is rare (< bound/2^64).
	limit := math.MaxUint64 - math.MaxUint64%bound
	var buf [8]byte
	for {
		read(buf[:])
		if v := binary.LittleEndian.Uint64(buf[:]); v < limit {
			return int(v % bound), nil //nolint:gosec // v % bound < bound = uint64(n) <= math.MaxInt
		}
	}
}

// read fills b from crypto/rand.Read, which never returns an error (Go 1.24+).
func read(b []byte) {
	_, _ = rand.Read(b)
}
