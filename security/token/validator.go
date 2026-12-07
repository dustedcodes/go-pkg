package token

import (
	"bytes"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/dustedcodes/go-pkg/security/aes"
	"github.com/dustedcodes/go-pkg/security/sig"
)

// Validator validates and decrypts signed tokens.
type Validator struct {
	now           func() time.Time
	encryptionKey []byte
	signingKey    []byte
}

// NewValidator creates a new token validator.
// encryptionKey must be 16, 24, or 32 bytes; signingKey must be non-empty.
func NewValidator(
	encryptionKey []byte,
	signingKey []byte,
) *Validator {
	if len(encryptionKey) != 16 && len(encryptionKey) != 24 && len(encryptionKey) != 32 {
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

// Validate verifies the signature, decrypts the payload, and checks the kind and expiry of a token.
func (v *Validator) Validate(kind, tok string) (verifiedData []byte, validUntil time.Time, err error) {
	// 1. Check that the token is not empty
	if tok == "" {
		return nil, time.Time{}, errors.New("empty token")
	}

	// 2. Decompose the token into the two core parts: signature and encrypted data
	const expectedTokenParams = 2
	tokenParts := strings.SplitN(tok, ".", expectedTokenParams)
	if len(tokenParts) != expectedTokenParams {
		return nil, time.Time{}, errors.New("token must consist of two parts: signature and data")
	}

	// 3. Base64 decode the signature and ciphertext strictly to prevent token malleability
	strictBase64 := base64.RawURLEncoding.Strict()
	signature, err := strictBase64.DecodeString(tokenParts[0])
	if err != nil {
		return nil, time.Time{}, errors.New("signature must be base64 encoded")
	}

	ciphertext, err := strictBase64.DecodeString(tokenParts[1])
	if err != nil {
		return nil, time.Time{}, errors.New("data must be base64 encoded")
	}

	// 4. Validate the signature before anything else (Encrypt-then-MAC)
	if !sig.ValidateSHA256(v.signingKey, ciphertext, signature) {
		return nil, time.Time{}, errors.New("signature does not match data")
	}

	// 5. Decrypt the ciphertext message
	plain, err := aes.Decrypt(v.encryptionKey, ciphertext)
	if err != nil {
		return nil, time.Time{}, errors.New("failed to decrypt data")
	}

	// 6. Message consists of three parts: the token kind, data, and the expiry date
	const expectedMsgParams = 3
	msgParts := strings.SplitN(string(plain), ".", expectedMsgParams)
	if len(msgParts) != expectedMsgParams {
		return nil, time.Time{}, errors.New("decrypted message must consist of 3 parts: token kind, data and expiry date")
	}

	// 7. Validate if the received token kind is the expected kind
	// (e.g. a session token should not pass validation for a password reset token)
	actualKind := msgParts[0]
	if subtle.ConstantTimeCompare([]byte(kind), []byte(actualKind)) != 1 {
		return nil, time.Time{}, errors.New("token doesn't match expected kind")
	}

	// 8. Validate the expiry of the token
	expiry, err := time.Parse(time.RFC3339, msgParts[2])
	if err != nil {
		return nil, time.Time{}, errors.New("token does not include a valid expiry date")
	}

	if v.now().UTC().After(expiry) {
		return nil, time.Time{}, errors.New("token expired")
	}

	// 9. Base64 decode data
	data, err := base64.RawURLEncoding.DecodeString(msgParts[1])
	if err != nil {
		return nil, time.Time{}, errors.New("failed to base64 decode plaintext message")
	}

	// 10. Return validated result
	return data, expiry, nil
}
