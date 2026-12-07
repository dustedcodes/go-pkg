// Package rng provides cryptographically secure random byte generation.
package rng

import (
	"crypto/rand"
	"fmt"
)

// GenerateBytes generates a cryptographically secure random byte slice of the given length.
func GenerateBytes(length int) []byte {
	if length < 0 {
		panic(fmt.Sprintf("rng: length must be non-negative, got %d", length))
	}
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Errorf("failed to generate %d random bytes: %w", length, err))
	}
	return b
}
