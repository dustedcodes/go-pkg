// Package token provides authenticated, encrypted, expiring token generation and validation.
//
// NewGenerator and NewValidator emit and verify versioned v2 tokens encrypted with
// AES-GCM (AEAD) and support zero-downtime key rotation via key IDs (with optional
// LegacyKeys validation for migrating existing v1 tokens).
package token

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dustedcodes/go-pkg/security/aescrypt"
)

const v2Prefix = "v2"

var (
	// ErrExpired indicates that a valid token has passed its expiration timestamp.
	ErrExpired = errors.New("token: expired")
	// ErrInvalid indicates that a token is empty, malformed, tampered, or fails authentication.
	ErrInvalid = errors.New("token: invalid token")
	// ErrUnknownKeyID indicates that a v2 token references a key ID not present in the validator's key ring.
	ErrUnknownKeyID = errors.New("token: unknown key ID")
	// ErrInvalidKind indicates that the token kind argument is empty or contains '.'.
	ErrInvalidKind = errors.New("token: invalid kind")
	// ErrInvalidTTL indicates that a non-positive TTL was passed to Generate.
	ErrInvalidTTL = errors.New("token: ttl must be positive")
	// ErrLegacyDisabled indicates that a v1 token was presented to a validator without legacy keys configured.
	ErrLegacyDisabled = errors.New("token: legacy v1 tokens are not enabled")
	// ErrUninitialized indicates that a nil or zero-value Generator or Validator was used without calling a constructor.
	ErrUninitialized = errors.New("token: generator or validator is not initialized")
	// ErrInvalidKeyID indicates that a key ID is empty or contains characters outside [A-Za-z0-9_-].
	ErrInvalidKeyID = errors.New("token: invalid key ID")
	// ErrInvalidKey indicates that an encryption or signing key is invalid (e.g., an AES key
	// that is not 16, 24, or 32 bytes long). It also wraps the underlying aescrypt or sig error.
	ErrInvalidKey = errors.New("token: invalid key")
	// ErrNoKeys indicates that NewValidator was called with an empty key ring.
	ErrNoKeys = errors.New("token: key ring must not be empty")
	// ErrInvalidLegacyKeys indicates that more than one LegacyKeys value was passed to
	// NewValidator or that the legacy encryption or signing key is invalid.
	ErrInvalidLegacyKeys = errors.New("token: invalid legacy keys")
	// ErrGenerate indicates that encrypting a new token failed (e.g., the random source failed).
	ErrGenerate = errors.New("token: failed generating token")
)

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

func v2AAD(keyID, kind string) []byte {
	return []byte(v2Prefix + "." + keyID + "." + kind)
}

// Generator generates authenticated, encrypted, expiring v2 AES-GCM tokens.
type Generator struct {
	now    func() time.Time
	keyID  string
	cipher *aescrypt.GCM
}

// NewGenerator creates a v2 AES-GCM (AEAD) token generator bound to keyID for key rotation.
// keyID must be non-empty and contain only URL-safe characters [A-Za-z0-9_-];
// encryptionKey must be 16, 24, or 32 bytes. Returned errors wrap ErrInvalidKeyID or ErrInvalidKey.
func NewGenerator(keyID string, encryptionKey []byte) (*Generator, error) {
	if !validKeyID(keyID) {
		return nil, fmt.Errorf("%w: must be non-empty and contain only [A-Za-z0-9_-]", ErrInvalidKeyID)
	}
	gcmCipher, err := aescrypt.NewGCM(encryptionKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	return &Generator{
		now:    time.Now,
		keyID:  keyID,
		cipher: gcmCipher,
	}, nil
}

// Generate encrypts and authenticates data with a token kind and positive time-to-live.
// kind must be non-empty and must not contain '.'. ttl must be > 0.
// Returns ErrUninitialized, ErrInvalidKind, or ErrInvalidTTL on invalid receiver or arguments.
func (g *Generator) Generate(kind string, data []byte, ttl time.Duration) (string, error) {
	if g == nil || g.cipher == nil {
		return "", ErrUninitialized
	}
	if kind == "" || strings.Contains(kind, ".") {
		return "", fmt.Errorf("%w: must be non-empty and must not contain '.'", ErrInvalidKind)
	}
	if ttl <= 0 {
		return "", ErrInvalidTTL
	}

	nowFn := g.now
	if nowFn == nil {
		nowFn = time.Now
	}
	expiry := nowFn().UTC().Add(ttl)
	encodedData := base64.RawURLEncoding.EncodeToString(data)

	plainText := fmt.Sprintf("%s.%s", encodedData, expiry.Format(time.RFC3339Nano))
	ciphertext, err := g.cipher.Encrypt([]byte(plainText), v2AAD(g.keyID, kind))
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrGenerate, err)
	}
	return fmt.Sprintf(
		"%s.%s.%s",
		v2Prefix,
		g.keyID,
		base64.RawURLEncoding.EncodeToString(ciphertext),
	), nil
}
