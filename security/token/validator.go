package token

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/dustedcodes/go-pkg/security/aescrypt"
	"github.com/dustedcodes/go-pkg/security/sig"
)

// LegacyKeys holds optional v1 (AES-CBC + HMAC-SHA256) keys to allow zero-downtime
// validation of legacy v1 tokens alongside v2 AES-GCM keys.
type LegacyKeys struct {
	// EncryptionKey is the v1 AES-CBC key and must be 16, 24, or 32 bytes long.
	EncryptionKey []byte
	// SigningKey is the non-empty v1 HMAC-SHA256 key used to authenticate ciphertexts.
	SigningKey []byte
}

// Validated holds the decrypted payload and metadata of a verified token,
// enabling callers to detect legacy v1 tokens or rotated key IDs during migration.
type Validated struct {
	// Data is the decrypted, authenticated payload.
	Data []byte
	// ValidUntil is the expiry time embedded in the token.
	ValidUntil time.Time
	// KeyID is the key ID the token was encrypted with (empty for legacy v1 tokens).
	KeyID string
	// Version is the token format version (1 or 2).
	Version int
	// IsLegacy reports whether the token uses the legacy v1 AES-CBC + HMAC format
	// and should be reissued.
	IsLegacy bool
}

// Validator validates and decrypts authenticated tokens.
type Validator struct {
	now           func() time.Time
	ciphers       map[string]*aescrypt.GCM
	encryptionKey []byte
	legacySigner  *sig.Signer
}

// NewValidator creates a v2 AES-GCM token validator backed by a key ring keyed by key ID
// for zero-downtime key rotation. Key IDs must be non-empty and contain only [A-Za-z0-9_-].
// At most one LegacyKeys configuration may optionally be passed to continue accepting v1
// tokens during a migration window. Returned errors wrap ErrNoKeys, ErrInvalidKeyID,
// ErrInvalidKey, or ErrInvalidLegacyKeys.
func NewValidator(keys map[string][]byte, legacy ...LegacyKeys) (*Validator, error) {
	if len(keys) == 0 {
		return nil, ErrNoKeys
	}

	ciphers := make(map[string]*aescrypt.GCM, len(keys))
	for kid, key := range keys {
		if !validKeyID(kid) {
			return nil, fmt.Errorf("%w %q: must be non-empty and contain only [A-Za-z0-9_-]", ErrInvalidKeyID, kid)
		}
		c, err := aescrypt.NewGCM(key)
		if err != nil {
			return nil, fmt.Errorf("%w %q: %w", ErrInvalidKey, kid, err)
		}
		ciphers[kid] = c
	}

	v := &Validator{
		now:     time.Now,
		ciphers: ciphers,
	}

	if len(legacy) > 1 {
		return nil, fmt.Errorf("%w: at most one LegacyKeys configuration may be provided", ErrInvalidLegacyKeys)
	}
	if len(legacy) == 1 {
		lk := legacy[0]
		if n := len(lk.EncryptionKey); n != 16 && n != 24 && n != 32 {
			return nil, fmt.Errorf("%w: encryption key must be 16, 24, or 32 bytes long", ErrInvalidLegacyKeys)
		}
		signer, err := sig.NewSHA256(lk.SigningKey)
		if err != nil {
			return nil, fmt.Errorf("%w: signing key: %w", ErrInvalidLegacyKeys, err)
		}
		v.encryptionKey = bytes.Clone(lk.EncryptionKey)
		v.legacySigner = signer
	}

	return v, nil
}

// Validate verifies the authenticity, decrypts the payload, and checks the kind and expiry of a token.
// It supports both versioned v2 (AES-GCM with key ID) and legacy v1 (AES-CBC + HMAC-SHA256) tokens.
// The returned Validated value carries the payload together with version and key ID metadata so
// callers can observe legacy v1 usage or old key IDs during rotation.
// Returned errors wrap exported sentinels (ErrExpired, ErrInvalid, ErrUnknownKeyID,
// ErrInvalidKind, ErrLegacyDisabled, ErrUninitialized) for inspection via errors.Is.
func (v *Validator) Validate(kind, tok string) (*Validated, error) {
	if v == nil || len(v.ciphers) == 0 {
		return nil, ErrUninitialized
	}
	if tok == "" {
		return nil, fmt.Errorf("%w: empty token", ErrInvalid)
	}
	// Reject CR/LF explicitly: Go's base64.Strict() ignores \r and \n, which would make tokens malleable.
	if strings.ContainsAny(tok, "\r\n") {
		return nil, fmt.Errorf("%w: token must not contain CR or LF", ErrInvalid)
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

func (v *Validator) validateV2(kind, tok string) (*Validated, error) {
	parts := strings.SplitN(tok, ".", 4)
	if len(parts) != 3 || parts[0] != v2Prefix {
		return nil, fmt.Errorf("%w: v2 token must consist of three parts", ErrInvalid)
	}

	keyID := parts[1]
	gcmCipher, ok := v.ciphers[keyID]
	if !ok {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, ErrUnknownKeyID)
	}

	strictBase64 := base64.RawURLEncoding.Strict()
	ciphertext, err := strictBase64.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: v2 payload must be base64 encoded", ErrInvalid)
	}

	plain, err := gcmCipher.Decrypt(ciphertext, v2AAD(keyID, kind))
	if err != nil {
		return nil, fmt.Errorf("%w: failed to verify and decrypt v2 token", ErrInvalid)
	}

	encodedData, expiryStr, ok := strings.Cut(string(plain), ".")
	if !ok {
		return nil, fmt.Errorf("%w: decrypted v2 payload is malformed", ErrInvalid)
	}
	if strings.ContainsAny(encodedData, "\r\n") {
		return nil, fmt.Errorf("%w: decrypted payload must not contain CR or LF", ErrInvalid)
	}

	expiry, err := time.Parse(time.RFC3339Nano, expiryStr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid expiry date", ErrInvalid)
	}

	if v.currentTime().After(expiry) {
		return nil, ErrExpired
	}

	data, err := strictBase64.DecodeString(encodedData)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to base64 decode plaintext message", ErrInvalid)
	}

	return &Validated{
		Data:       data,
		ValidUntil: expiry,
		KeyID:      keyID,
		Version:    2,
		IsLegacy:   false,
	}, nil
}

func (v *Validator) validateV1(kind, tok string) (*Validated, error) {
	if len(v.encryptionKey) == 0 || v.legacySigner == nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, ErrLegacyDisabled)
	}

	// Decompose the token into the two core parts: signature and encrypted data.
	const expectedTokenParams = 2
	tokenParts := strings.SplitN(tok, ".", expectedTokenParams)
	if len(tokenParts) != expectedTokenParams {
		return nil, fmt.Errorf("%w: token must consist of two parts", ErrInvalid)
	}

	// Base64 decode the signature and ciphertext strictly to prevent token malleability.
	strictBase64 := base64.RawURLEncoding.Strict()
	signature, err := strictBase64.DecodeString(tokenParts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: signature must be base64 encoded", ErrInvalid)
	}

	ciphertext, err := strictBase64.DecodeString(tokenParts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: data must be base64 encoded", ErrInvalid)
	}

	// Validate the signature before anything else (Encrypt-then-MAC).
	if !v.legacySigner.Verify(ciphertext, signature) {
		return nil, fmt.Errorf("%w: signature does not match data", ErrInvalid)
	}

	// Decrypt the ciphertext message.
	plain, err := aescrypt.DecryptCBC(v.encryptionKey, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to decrypt data", ErrInvalid)
	}

	// Message consists of three parts: the token kind, data, and the expiry date.
	const expectedMsgParams = 3
	msgParts := strings.SplitN(string(plain), ".", expectedMsgParams)
	if len(msgParts) != expectedMsgParams {
		return nil, fmt.Errorf("%w: decrypted message must consist of 3 parts", ErrInvalid)
	}

	// Validate that the received token kind matches the expected kind.
	actualKind := msgParts[0]
	if subtle.ConstantTimeCompare([]byte(kind), []byte(actualKind)) != 1 {
		return nil, fmt.Errorf("%w: token does not match expected kind", ErrInvalid)
	}

	// Validate the expiry of the token.
	expiry, err := time.Parse(time.RFC3339, msgParts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: invalid expiry date", ErrInvalid)
	}

	if v.currentTime().After(expiry) {
		return nil, ErrExpired
	}

	if strings.ContainsAny(msgParts[1], "\r\n") {
		return nil, fmt.Errorf("%w: decrypted payload must not contain CR or LF", ErrInvalid)
	}

	// Base64 decode data.
	data, err := strictBase64.DecodeString(msgParts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: failed to base64 decode plaintext message", ErrInvalid)
	}

	return &Validated{
		Data:       data,
		ValidUntil: expiry,
		Version:    1,
		IsLegacy:   true,
	}, nil
}
