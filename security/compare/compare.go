// Package compare provides constant-time comparison helpers for cryptographic values.
package compare

import "crypto/subtle"

// Hashes validates two byte slices in constant time to prevent timing attacks.
func Hashes(hash1, hash2 []byte) bool {
	return subtle.ConstantTimeCompare(hash1, hash2) == 1
}
