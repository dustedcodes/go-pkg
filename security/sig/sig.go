// Package sig provides HMAC signature computation and constant-time verification.
package sig

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"hash"
)

// HashFactory creates a new hash.Hash.
type HashFactory = func() hash.Hash

// Compute calculates an HMAC signature for a given hashing function, key, and message.
func Compute(hasher HashFactory, key, msg []byte) []byte {
	mac := hmac.New(hasher, key)
	if _, err := mac.Write(msg); err != nil {
		panic(fmt.Errorf("error generating HMAC hash: %w", err))
	}
	return mac.Sum(nil)
}

// Validate verifies an existing HMAC signature in constant time.
func Validate(hasher HashFactory, key, msg, signature []byte) bool {
	actualSignature := Compute(hasher, key, msg)
	return hmac.Equal(signature, actualSignature)
}

// ComputeSHA256 calculates an HMAC-SHA256 signature for a given key and message.
func ComputeSHA256(key, msg []byte) []byte {
	return Compute(sha256.New, key, msg)
}

// ValidateSHA256 verifies an existing HMAC-SHA256 signature in constant time.
func ValidateSHA256(key, msg, signature []byte) bool {
	return Validate(sha256.New, key, msg, signature)
}
