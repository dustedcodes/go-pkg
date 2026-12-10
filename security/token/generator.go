package token

import (
	"encoding/base64"
	"fmt"
	"time"

	"github.com/dustedcodes/go-pkg/security/aescrypt"
)

// Generator generates authenticated, encrypted, expiring AES-GCM tokens.
type Generator struct {
	keyID  string
	cipher *aescrypt.GCM
}

// NewGenerator creates an AES-GCM (AEAD) token generator bound to keyID for key rotation.
// keyID must be non-empty and contain only URL-safe characters [A-Za-z0-9_-];
// encryptionKey must be 16, 24, or 32 bytes. Returned errors wrap ErrInvalidKeyID or ErrInvalidKey.
func NewGenerator(keyID string, encryptionKey []byte) (*Generator, error) {
	if !validKeyID(keyID) {
		return nil, fmt.Errorf("%w: %s", ErrInvalidKeyID, keyIDRule)
	}
	gcmCipher, err := aescrypt.NewGCM(encryptionKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKey, err)
	}
	return &Generator{keyID: keyID, cipher: gcmCipher}, nil
}

// Generate encrypts and authenticates data with a token kind and positive time-to-live.
// kind must be non-empty and must not contain '.'. ttl must be > 0.
// Returns ErrUninitialized, ErrInvalidKind, or ErrInvalidTTL on invalid receiver or arguments,
// and ErrTooLong if the resulting token would exceed MaxLength.
func (g *Generator) Generate(kind string, data []byte, ttl time.Duration) (string, error) {
	if g == nil || g.cipher == nil {
		return "", ErrUninitialized
	}
	if !validKind(kind) {
		return "", fmt.Errorf("%w: must be non-empty and must not contain '.'", ErrInvalidKind)
	}
	if ttl <= 0 {
		return "", ErrInvalidTTL
	}

	plain := encodePlaintext(time.Now().Add(ttl), data)
	ciphertext, err := g.cipher.Encrypt(plain, tokenAAD(g.keyID, kind))
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrGenerate, err)
	}
	tok := tokenVersion + "." + g.keyID + "." + base64.RawURLEncoding.EncodeToString(ciphertext)
	if len(tok) > MaxLength {
		return "", fmt.Errorf("%w: %d bytes exceeds %d; store large payloads server-side and embed a reference", ErrTooLong, len(tok), MaxLength)
	}
	return tok, nil
}
