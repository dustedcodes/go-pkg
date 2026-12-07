// Package token provides encrypted and HMAC-signed expiring token generation and validation.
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

// Generator generates signed and encrypted tokens.
type Generator struct {
	now           func() time.Time
	encryptionKey []byte
	signingKey    []byte
}

// NewGenerator creates a new token generator.
// encryptionKey must be 16, 24, or 32 bytes; signingKey must be non-empty.
func NewGenerator(
	encryptionKey []byte,
	signingKey []byte,
) *Generator {
	if len(encryptionKey) != 16 && len(encryptionKey) != 24 && len(encryptionKey) != 32 {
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

// Generate encrypts and signs data with a token kind and time-to-live.
// kind must be non-empty and must not contain '.'.
func (g *Generator) Generate(kind string, data []byte, ttl time.Duration) (string, error) {
	if kind == "" || strings.Contains(kind, ".") {
		return "", errors.New("token kind must be non-empty and must not contain '.'")
	}

	// 1. Generate expiry date
	expiry := g.now().UTC().Add(ttl)

	// 2. Concatenate the token parts
	encodedData := base64.RawURLEncoding.EncodeToString(data)
	plainText := fmt.Sprintf("%s.%s.%s", kind, encodedData, expiry.Format(time.RFC3339))

	// 3. Encrypt the data
	ciphertext, err := aes.Encrypt(g.encryptionKey, []byte(plainText))
	if err != nil {
		return "", fmt.Errorf("could not generate token: %w", err)
	}

	// 4. Compute a signature (Encrypt-then-MAC)
	signature := sig.ComputeSHA256(g.signingKey, ciphertext)

	// 5. Concatenate signature and ciphertext into token
	tok := fmt.Sprintf(
		"%s.%s",
		base64.RawURLEncoding.EncodeToString(signature),
		base64.RawURLEncoding.EncodeToString(ciphertext))

	return tok, nil
}
