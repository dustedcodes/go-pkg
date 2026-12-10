// Package token provides authenticated, encrypted, expiring token generation and validation.
//
// NewGenerator and NewValidator emit and verify versioned AES-GCM (AEAD) tokens
// supporting zero-downtime key rotation via URL-safe key IDs.
//
// Wire format:
//
//	v1.<keyID>.<base64url( nonce || AES-GCM( expiry || data ) || tag )>
//
// where expiry is the 8-byte big-endian Unix seconds followed by the 4-byte big-endian
// nanoseconds of the expiry time, and the AES-GCM additional data is "v1.<keyID>.<kind>".
package token

import (
	"encoding/binary"
	"errors"
	"strings"
	"time"
)

const tokenVersion = "v1"

// MaxLength is the maximum length in bytes of a token produced by Generate or accepted by
// Validate. It keeps tokens within common URL and cookie size limits and bounds the work
// Validate performs on untrusted input before decoding or decrypting anything.
const MaxLength = 4096

var (
	// ErrExpired indicates that an authentic token has passed its expiration time.
	// It does not wrap ErrInvalid, so callers can tell an expired link from a forged one.
	ErrExpired = errors.New("token: expired")
	// ErrInvalid indicates that a token is empty, malformed, tampered, or fails authentication.
	ErrInvalid = errors.New("token: invalid token")
	// ErrUnknownKeyID indicates that a token references a valid key ID not present in the
	// validator's key ring. Validate wraps it together with ErrInvalid.
	ErrUnknownKeyID = errors.New("token: unknown key ID")
	// ErrInvalidKind indicates that the token kind argument is empty or contains '.'.
	ErrInvalidKind = errors.New("token: invalid kind")
	// ErrInvalidTTL indicates that a non-positive TTL was passed to Generate.
	ErrInvalidTTL = errors.New("token: ttl must be positive")
	// ErrUninitialized indicates that a nil or zero-value Generator or Validator was used without calling a constructor.
	ErrUninitialized = errors.New("token: generator or validator is not initialized")
	// ErrInvalidKeyID indicates that a key ID is empty or contains characters outside [A-Za-z0-9_-].
	ErrInvalidKeyID = errors.New("token: invalid key ID")
	// ErrInvalidKey indicates that an encryption key is invalid (e.g., not 16, 24, or 32 bytes long).
	// It also wraps the underlying aescrypt error.
	ErrInvalidKey = errors.New("token: invalid key")
	// ErrNoKeys indicates that NewValidator was called with an empty key ring.
	ErrNoKeys = errors.New("token: key ring must not be empty")
	// ErrTooLong indicates that a token would exceed (Generate) or exceeds (Validate) MaxLength.
	// Validate wraps it together with ErrInvalid.
	ErrTooLong = errors.New("token: token exceeds maximum length")
	// ErrGenerate indicates an unexpected internal failure while encrypting a new token.
	ErrGenerate = errors.New("token: failed generating token")
)

// keyIDRule describes the accepted key ID syntax in error messages.
const keyIDRule = "must be non-empty and contain only [A-Za-z0-9_-]"

// validKeyID reports whether keyID is non-empty and contains only [A-Za-z0-9_-].
func validKeyID(keyID string) bool {
	if keyID == "" {
		return false
	}
	for i := range len(keyID) {
		c := keyID[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// validKind reports whether kind is non-empty and free of '.', which separates AAD fields.
func validKind(kind string) bool {
	return kind != "" && !strings.Contains(kind, ".")
}

// tokenAAD binds a token's ciphertext to its version, key ID, and kind.
func tokenAAD(keyID, kind string) []byte {
	return []byte(tokenVersion + "." + keyID + "." + kind)
}

// expirySize is the length of the encoded expiry prefix of a token's plaintext.
const expirySize = 12

// encodePlaintext returns expiry (Unix seconds and nanoseconds, big-endian) followed by data.
func encodePlaintext(expiry time.Time, data []byte) []byte {
	plain := make([]byte, expirySize, expirySize+len(data))
	binary.BigEndian.PutUint64(plain[:8], uint64(expiry.Unix()))                 //nolint:gosec // two's-complement round trip; decoded as int64
	binary.BigEndian.PutUint32(plain[8:expirySize], uint32(expiry.Nanosecond())) //nolint:gosec // Nanosecond is in [0, 1e9)
	return append(plain, data...)
}

// decodePlaintext splits a decrypted token plaintext into its UTC expiry and data.
func decodePlaintext(plain []byte) (expiry time.Time, data []byte, ok bool) {
	if len(plain) < expirySize {
		return time.Time{}, nil, false
	}
	sec := int64(binary.BigEndian.Uint64(plain[:8])) //nolint:gosec // reverses encodePlaintext
	nsec := binary.BigEndian.Uint32(plain[8:expirySize])
	if nsec >= uint32(time.Second) {
		return time.Time{}, nil, false
	}
	return time.Unix(sec, int64(nsec)).UTC(), plain[expirySize:], true
}
