// Package digest computes deterministic SHA-256 fingerprints of ordered string fields,
// for cache keys, content hashes and HTTP entity tags.
//
// Joining fields before hashing is a common mistake: SHA256("ab"+"c") equals
// SHA256("a"+"bc"), so two different inputs share one fingerprint. Fields frames every
// field with its length first, so distinct field lists never collide this way.
//
// A digest is not a MAC: anyone who knows the fields can compute it. Use security/sig
// when a fingerprint must prove who produced it.
package digest

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
)

// Fields returns the lowercase hex SHA-256 digest of fields.
//
// Each field is framed as its decimal byte length, a colon, and its bytes (a netstring
// without the trailing comma) before hashing. The framing is prefix-free, so distinct
// field lists never share an encoding: ("ab", "c"), ("a", "bc"), ("abc") and ("abc", "")
// all produce different digests. Fields with no arguments returns the SHA-256 of empty
// input. SHA-256 is FIPS 140-approved.
//
// The encoding is a stable wire format, pinned by known-answer tests: digests stored or
// sent elsewhere stay valid across releases.
func Fields(fields ...string) string {
	h := sha256.New()
	var lenBuf [20]byte // fits any int64 in decimal
	for _, f := range fields {
		h.Write(strconv.AppendInt(lenBuf[:0], int64(len(f)), 10))
		h.Write([]byte{':'})
		h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}
