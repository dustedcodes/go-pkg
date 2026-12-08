// Package compare provides constant-time comparison helpers for cryptographic values.
package compare

import "crypto/subtle"

// Hashes validates two byte slices in constant time to prevent timing attacks.
// Note: Two empty/nil slices are considered equal (matching crypto/subtle.ConstantTimeCompare).
// Use NonEmptyBytes when empty inputs must fail closed.
func Hashes(hash1, hash2 []byte) bool {
	return subtle.ConstantTimeCompare(hash1, hash2) == 1
}

// Bytes compares two byte slices in constant time.
// Two empty/nil slices are considered equal; use NonEmptyBytes to reject empty inputs.
func Bytes(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

// Strings compares two strings in constant time.
// Two empty strings are considered equal; use NonEmptyStrings to reject empty inputs.
func Strings(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// NonEmptyBytes compares two byte slices in constant time and returns false if either is empty.
func NonEmptyBytes(a, b []byte) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

// NonEmptyStrings compares two strings in constant time and returns false if either is empty.
func NonEmptyStrings(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
