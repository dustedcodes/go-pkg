package token

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dustedcodes/go-pkg/security/aes"
	"github.com/dustedcodes/go-pkg/security/sig"
)

// LegacyKeys holds optional v1 (AES-CBC + HMAC-SHA256) keys to allow zero-downtime
// validation of legacy v1 tokens alongside v2 AES-GCM keys.
type LegacyKeys struct {
	EncryptionKey []byte
	SigningKey    []byte
}

// ValidatedToken holds the decrypted payload and metadata of a verified token,
// enabling callers to detect legacy v1 tokens or rotated key IDs during migration.
type ValidatedToken struct {
	Data       []byte
	ValidUntil time.Time
	KeyID      string
	Version    int
	IsLegacy   bool
}

// Validator validates and decrypts authenticated tokens.
type Validator struct {
	now           func() time.Time
	keys          map[string][]byte
	encryptionKey []byte
	signingKey    []byte
}

// NewValidator creates a legacy v1 (AES-CBC + HMAC-SHA256) token validator.
// encryptionKey must be 16, 24, or 32 bytes; signingKey must be non-empty.
//
// Deprecated: Use NewGCMValidator for v2 AES-GCM tokens with key rotation
// and error returns instead of panics.
func NewValidator(
	encryptionKey []byte,
	signingKey []byte,
) *Validator {
	if !validAESKeyLen(encryptionKey) {
		panic("encryptionKey must be 16, 24, or 32 bytes long.")
	}
	if len(signingKey) == 0 {
		panic("signingKey cannot be empty.")
	}
	return &Validator{
		now:           time.Now,
		encryptionKey: bytes.Clone(encryptionKey),
		signingKey:    bytes.Clone(signingKey),
	}
}

// NewGCMValidator creates a v2 AES-GCM token validator backed by a key ring keyed by key ID
// for zero-downtime key rotation. Key IDs must be non-empty and contain only [A-Za-z0-9_-].
// Optionally pass LegacyKeys to continue accepting v1 tokens during a migration window.
func NewGCMValidator(keys map[string][]byte, legacy ...LegacyKeys) (*Validator, error) {
	if len(keys) == 0 {
		return nil, errors.New("keys map cannot be empty")
	}

	cloned := make(map[string][]byte, len(keys))
	for kid, key := range keys {
		if !validKeyID(kid) {
			return nil, fmt.Errorf("invalid key ID %q: must be non-empty and contain only [A-Za-z0-9_-]", kid)
		}
		if !validAESKeyLen(key) {
			return nil, fmt.Errorf("key %q must be 16, 24, or 32 bytes long", kid)
		}
		cloned[kid] = bytes.Clone(key)
	}

	v := &Validator{
		now:  time.Now,
		keys: cloned,
	}

	if len(legacy) > 1 {
		return nil, errors.New("at most one LegacyKeys configuration may be provided")
	}
	if len(legacy) == 1 {
		lk := legacy[0]
		if !validAESKeyLen(lk.EncryptionKey) {
			return nil, errors.New("legacy encryptionKey must be 16, 24, or 32 bytes long")
		}
		if len(lk.SigningKey) == 0 {
			return nil, errors.New("legacy signingKey cannot be empty")
		}
		v.encryptionKey = bytes.Clone(lk.EncryptionKey)
		v.signingKey = bytes.Clone(lk.SigningKey)
	}

	return v, nil
}

// Validate verifies the authenticity, decrypts the payload, and checks the kind and expiry of a token.
// It supports both versioned v2 (AES-GCM with key ID) and legacy v1 (AES-CBC + HMAC-SHA256) tokens.
// Returned errors wrap exported sentinels (ErrExpired, ErrInvalidToken, ErrUnknownKeyID,
// ErrInvalidKind, ErrLegacyDisabled, ErrV2Disabled) for inspection via errors.Is.
func (v *Validator) Validate(kind, tok string) (verifiedData []byte, validUntil time.Time, err error) {
	vt, err := v.ValidateToken(kind, tok)
	if err != nil {
		return nil, time.Time{}, err
	}
	return vt.Data, vt.ValidUntil, nil
}

// ValidateToken behaves like Validate and also returns token version and key ID metadata
// so callers can observe legacy v1 usage or old key IDs during rotation.
func (v *Validator) ValidateToken(kind, tok string) (*ValidatedToken, error) {
	if tok == "" {
		return nil, fmt.Errorf("%w: empty token", ErrInvalidToken)
	}
	if kind == "" || strings.Contains(kind, ".") {
		return nil, fmt.Errorf("%w: invalid expected token kind", ErrInvalidKind)
	}

	if strings.HasPrefix(tok, v2Prefix+".") {
		return v.validateV2(kind, tok)
	}
	return v.validateV1(kind, tok)
}

func (v *Validator) currentTime() time.Time {
	if v != nil && v.now != nil {
		return v.now().UTC()
	}
	return time.Now().UTC()
}

func (v *Validator) validateV2(kind, tok string) (*ValidatedToken, error) {
	if v == nil || len(v.keys) == 0 {
		return nil, ErrV2Disabled
	}

	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[0] != v2Prefix {
		return nil, fmt.Errorf("%w: v2 token must consist of three parts", ErrInvalidToken)
	}

	keyID := parts[1]
	key, ok := v.keys[keyID]
	if !ok {
		return nil, ErrUnknownKeyID
	}

	strictBase64 := base64.RawURLEncoding.Strict()
	ciphertext, err := strictBase64.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: v2 payload must be base64 encoded", ErrInvalidToken)
	}

	plain, err := aes.DecryptGCM(key, ciphertext, v2AAD(keyID, kind))
	if err != nil {
		return nil, fmt.Errorf("%w: failed to verify and decrypt v2 token", ErrInvalidToken)
	}

	encodedData, expiryStr, ok := strings.Cut(string(plain), ".")
	if !ok {
		return nil, fmt.Errorf("%w: decrypted v2 payload is malformed", ErrInvalidToken)
	}

	expiry, err := time.Parse(time.RFC3339Nano, expiryStr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid expiry date", ErrInvalidToken)
	}

	if v.currentTime().After(expiry) {
		return nil, ErrExpired
	}

	data, err := strictBase64.DecodeString(encodedData)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to base64 decode plaintext message", ErrInvalidToken)
	}

	return &ValidatedToken{
		Data:       data,
		ValidUntil: expiry,
		KeyID:      keyID,
		Version:    2,
		IsLegacy:   false,
	}, nil
}

func (v *Validator) validateV1(kind, tok string) (*ValidatedToken, error) {
	if v == nil || len(v.encryptionKey) == 0 || len(v.signingKey) == 0 {
		return nil, ErrLegacyDisabled
	}

	// Decompose the token into the two core parts: signature and encrypted data.
	const expectedTokenParams = 2
	tokenParts := strings.SplitN(tok, ".", expectedTokenParams)
	if len(tokenParts) != expectedTokenParams {
		return nil, fmt.Errorf("%w: token must consist of two parts", ErrInvalidToken)
	}

	// Base64 decode the signature and ciphertext strictly to prevent token malleability.
	strictBase64 := base64.RawURLEncoding.Strict()
	signature, err := strictBase64.DecodeString(tokenParts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: signature must be base64 encoded", ErrInvalidToken)
	}

	ciphertext, err := strictBase64.DecodeString(tokenParts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: data must be base64 encoded", ErrInvalidToken)
	}

	// Validate the signature before anything else (Encrypt-then-MAC).
	if !sig.ValidateSHA256(v.signingKey, ciphertext, signature) {
		return nil, fmt.Errorf("%w: signature does not match data", ErrInvalidToken)
	}

	// Decrypt the ciphertext message.
	plain, err := aes.DecryptCBC(v.encryptionKey, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to decrypt data", ErrInvalidToken)
	}

	// Message consists of three parts: the token kind, data, and the expiry date.
	const expectedMsgParams = 3
	msgParts := strings.SplitN(string(plain), ".", expectedMsgParams)
	if len(msgParts) != expectedMsgParams {
		return nil, fmt.Errorf("%w: decrypted message must consist of 3 parts", ErrInvalidToken)
	}

	// Validate that the received token kind matches the expected kind.
	actualKind := msgParts[0]
	if subtle.ConstantTimeCompare([]byte(kind), []byte(actualKind)) != 1 {
		return nil, fmt.Errorf("%w: token does not match expected kind", ErrInvalidToken)
	}

	// Validate the expiry of the token.
	expiry, err := time.Parse(time.RFC3339, msgParts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid expiry date", ErrInvalidToken)
	}

	if v.currentTime().After(expiry) {
		return nil, ErrExpired
	}

	// Base64 decode data.
	data, err := strictBase64.DecodeString(msgParts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: failed to base64 decode plaintext message", ErrInvalidToken)
	}

	return &ValidatedToken{
		Data:       data,
		ValidUntil: expiry,
		Version:    1,
		IsLegacy:   true,
	}, nil
}
