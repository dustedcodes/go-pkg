package token

import (
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/dustedcodes/go-pkg/security/aescrypt"
)

// Validated holds the decrypted payload and metadata of a verified token,
// enabling callers to observe which key ID encrypted the token during rotation.
type Validated struct {
	// Data is the decrypted, authenticated payload.
	Data []byte
	// ValidUntil is the expiry time embedded in the token.
	ValidUntil time.Time
	// KeyID is the key ID the token was encrypted with.
	KeyID string
}

// Validator validates and decrypts authenticated AES-GCM tokens.
type Validator struct {
	now     func() time.Time
	ciphers map[string]*aescrypt.GCM
}

// NewValidator creates an AES-GCM token validator backed by a key ring keyed by key ID
// for zero-downtime key rotation. Key IDs must be non-empty and contain only [A-Za-z0-9_-].
// Returned errors wrap ErrNoKeys, ErrInvalidKeyID, or ErrInvalidKey.
func NewValidator(keys map[string][]byte) (*Validator, error) {
	if len(keys) == 0 {
		return nil, ErrNoKeys
	}

	ciphers := make(map[string]*aescrypt.GCM, len(keys))
	for kid, key := range keys {
		if !validKeyID(kid) {
			return nil, fmt.Errorf("%w: must be non-empty and contain only [A-Za-z0-9_-]", ErrInvalidKeyID)
		}
		c, err := aescrypt.NewGCM(key)
		if err != nil {
			return nil, fmt.Errorf("%w %q: %w", ErrInvalidKey, kid, err)
		}
		ciphers[kid] = c
	}

	return &Validator{
		now:     time.Now,
		ciphers: ciphers,
	}, nil
}

// Validate verifies the authenticity, decrypts the payload, and checks the kind and expiry of a token.
// The returned Validated value carries the payload together with expiry and key ID metadata.
// Returned errors wrap exported sentinels (ErrExpired, ErrInvalid, ErrUnknownKeyID,
// ErrInvalidKind, ErrUninitialized, and ErrTooLong for tokens longer than MaxLength) for
// inspection via errors.Is.
func (v *Validator) Validate(kind, tok string) (*Validated, error) {
	if v == nil || len(v.ciphers) == 0 {
		return nil, ErrUninitialized
	}
	if kind == "" || strings.Contains(kind, ".") {
		return nil, fmt.Errorf("%w: invalid expected token kind", ErrInvalidKind)
	}
	if tok == "" {
		return nil, fmt.Errorf("%w: empty token", ErrInvalid)
	}
	if len(tok) > MaxLength {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, ErrTooLong)
	}
	// Reject CR/LF explicitly: Go's base64.Strict() ignores \r and \n, which would make tokens malleable.
	if strings.ContainsAny(tok, "\r\n") {
		return nil, fmt.Errorf("%w: token must not contain CR or LF", ErrInvalid)
	}

	parts := strings.SplitN(tok, ".", 4)
	if len(parts) != 3 || parts[0] != tokenVersion {
		return nil, fmt.Errorf("%w: token must consist of three parts with version prefix %q", ErrInvalid, tokenVersion)
	}

	keyID := parts[1]
	if !validKeyID(keyID) {
		return nil, fmt.Errorf("%w: invalid key ID", ErrInvalid)
	}
	gcmCipher, ok := v.ciphers[keyID]
	if !ok {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, ErrUnknownKeyID)
	}

	strictBase64 := base64.RawURLEncoding.Strict()
	ciphertext, err := strictBase64.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("%w: payload must be base64 encoded", ErrInvalid)
	}

	plain, err := gcmCipher.Decrypt(ciphertext, tokenAAD(keyID, kind))
	if err != nil {
		return nil, fmt.Errorf("%w: failed to verify and decrypt token", ErrInvalid)
	}

	encodedData, expiryStr, ok := strings.Cut(string(plain), ".")
	if !ok {
		return nil, fmt.Errorf("%w: decrypted payload is malformed", ErrInvalid)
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
	}, nil
}

func (v *Validator) currentTime() time.Time {
	if v != nil && v.now != nil {
		return v.now().UTC()
	}
	return time.Now().UTC()
}
