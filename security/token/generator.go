// Package token provides authenticated, encrypted, expiring token generation and validation.
//
// Prefer NewGCMGenerator and NewGCMValidator for new deployments: they emit versioned
// v2 tokens encrypted with AES-GCM (AEAD) and support zero-downtime key rotation via key IDs.
package token

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dustedcodes/go-pkg/security/aes"
	"github.com/dustedcodes/go-pkg/security/sig"
)

const v2Prefix = "v2"

var (
	// ErrExpired indicates that a valid token has passed its expiration timestamp.
	ErrExpired = errors.New("token: expired")
	// ErrInvalidToken indicates that a token is empty, malformed, tampered, or fails authentication.
	ErrInvalidToken = errors.New("token: invalid token")
	// ErrUnknownKeyID indicates that a v2 token references a key ID not present in the validator's key ring.
	ErrUnknownKeyID = errors.New("token: unknown key ID")
	// ErrInvalidKind indicates that the token kind argument is empty or contains '.'.
	ErrInvalidKind = errors.New("token: invalid kind")
	// ErrLegacyDisabled indicates that a v1 token was presented to a validator without legacy keys configured.
	ErrLegacyDisabled = errors.New("token: legacy v1 tokens are not enabled")
	// ErrV2Disabled indicates that a v2 token was presented to a validator without v2 keys configured.
	ErrV2Disabled = errors.New("token: v2 tokens are not enabled")
	// ErrUninitialized indicates that a zero-value Generator was used without calling a constructor.
	ErrUninitialized = errors.New("token: generator is not initialized")
)

func validAESKeyLen(key []byte) bool {
	n := len(key)
	return n == 16 || n == 24 || n == 32
}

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

// Generator generates authenticated, encrypted, expiring tokens.
type Generator struct {
	now           func() time.Time
	keyID         string
	encryptionKey []byte
	signingKey    []byte
	useGCM        bool
}

// NewGenerator creates a legacy v1 (AES-CBC + HMAC-SHA256) token generator.
// encryptionKey must be 16, 24, or 32 bytes; signingKey must be non-empty.
//
// Deprecated: Use NewGCMGenerator for v2 AES-GCM (AEAD) tokens with key rotation
// and error returns instead of panics.
func NewGenerator(
	encryptionKey []byte,
	signingKey []byte,
) *Generator {
	if !validAESKeyLen(encryptionKey) {
		panic("encryptionKey must be 16, 24, or 32 bytes long.")
	}
	if len(signingKey) == 0 {
		panic("signingKey cannot be empty.")
	}
	return &Generator{
		now:           time.Now,
		encryptionKey: bytes.Clone(encryptionKey),
		signingKey:    bytes.Clone(signingKey),
	}
}

// NewGCMGenerator creates a v2 AES-GCM (AEAD) token generator bound to keyID for key rotation.
// keyID must be non-empty and contain only URL-safe characters [A-Za-z0-9_-];
// encryptionKey must be 16, 24, or 32 bytes.
func NewGCMGenerator(keyID string, encryptionKey []byte) (*Generator, error) {
	if !validKeyID(keyID) {
		return nil, errors.New("keyID must be non-empty and contain only [A-Za-z0-9_-]")
	}
	if !validAESKeyLen(encryptionKey) {
		return nil, errors.New("encryptionKey must be 16, 24, or 32 bytes long")
	}
	return &Generator{
		now:           time.Now,
		keyID:         keyID,
		encryptionKey: bytes.Clone(encryptionKey),
		useGCM:        true,
	}, nil
}

// Generate encrypts and authenticates data with a token kind and time-to-live.
// kind must be non-empty and must not contain '.'.
func (g *Generator) Generate(kind string, data []byte, ttl time.Duration) (string, error) {
	if g == nil || len(g.encryptionKey) == 0 {
		return "", ErrUninitialized
	}
	if kind == "" || strings.Contains(kind, ".") {
		return "", fmt.Errorf("%w: must be non-empty and must not contain '.'", ErrInvalidKind)
	}

	nowFn := g.now
	if nowFn == nil {
		nowFn = time.Now
	}
	expiry := nowFn().UTC().Add(ttl)
	encodedData := base64.RawURLEncoding.EncodeToString(data)

	if g.useGCM {
		plainText := fmt.Sprintf("%s.%s", encodedData, expiry.Format(time.RFC3339Nano))
		ciphertext, err := aes.EncryptGCM(g.encryptionKey, []byte(plainText), v2AAD(g.keyID, kind))
		if err != nil {
			return "", fmt.Errorf("could not generate v2 token: %w", err)
		}
		return fmt.Sprintf(
			"%s.%s.%s",
			v2Prefix,
			g.keyID,
			base64.RawURLEncoding.EncodeToString(ciphertext),
		), nil
	}

	plainText := fmt.Sprintf("%s.%s.%s", kind, encodedData, expiry.Format(time.RFC3339))

	ciphertext, err := aes.EncryptCBC(g.encryptionKey, []byte(plainText))
	if err != nil {
		return "", fmt.Errorf("could not generate token: %w", err)
	}

	// Compute signature over ciphertext (Encrypt-then-MAC).
	signature := sig.ComputeSHA256(g.signingKey, ciphertext)

	tok := fmt.Sprintf(
		"%s.%s",
		base64.RawURLEncoding.EncodeToString(signature),
		base64.RawURLEncoding.EncodeToString(ciphertext))

	return tok, nil
}
