// Package aescrypt provides authenticated AES-GCM (AEAD) encryption and decryption helpers.
//
// Prefer NewGCM for repeated operations with the same key, or use EncryptGCM / DecryptGCM
// for one-shot encryption and decryption.
package aescrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"

	"github.com/dustedcodes/go-pkg/security/rng"
)

var (
	// ErrInvalidKeyLength indicates that an AES key is not 16, 24, or 32 bytes long.
	ErrInvalidKeyLength = errors.New("aescrypt: encryption key must be 16, 24, or 32 bytes long")
	// ErrCiphertextTooShort indicates that the ciphertext is shorter than the minimum valid length.
	ErrCiphertextTooShort = errors.New("aescrypt: ciphertext is too short")
	// ErrDecryptionFailed indicates that AES-GCM authentication or decryption failed.
	ErrDecryptionFailed = errors.New("aescrypt: failed to decrypt and authenticate ciphertext")
	// ErrUninitialized indicates that a nil or zero-value GCM cipher was used without calling NewGCM.
	ErrUninitialized = errors.New("aescrypt: GCM cipher is not initialized")
	// ErrCipher indicates an internal failure while setting up the cipher or generating a nonce.
	ErrCipher = errors.New("aescrypt: cipher operation failed")
)

func validateKeyLength(key []byte) error {
	keyLen := len(key)
	if keyLen != 16 && keyLen != 24 && keyLen != 32 {
		return fmt.Errorf("%w (got %d)", ErrInvalidKeyLength, keyLen)
	}
	return nil
}

// GCM is a reusable, goroutine-safe AES-GCM (AEAD) cipher initialized once from a key.
type GCM struct {
	aead cipher.AEAD
}

// NewGCM validates key (16, 24, or 32 bytes) and returns a reusable AES-GCM cipher.
func NewGCM(key []byte) (*GCM, error) {
	if err := validateKeyLength(key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("%w (creating AES cipher): %w", ErrCipher, err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w (creating GCM): %w", ErrCipher, err)
	}
	return &GCM{aead: aead}, nil
}

// Encrypt encrypts and authenticates plain with a random nonce prepended to the ciphertext.
// additionalData may be nil.
func (g *GCM) Encrypt(plain, additionalData []byte) ([]byte, error) {
	if g == nil || g.aead == nil {
		return nil, ErrUninitialized
	}
	nonce, err := rng.Bytes(g.aead.NonceSize())
	if err != nil {
		return nil, fmt.Errorf("%w (generating GCM nonce): %w", ErrCipher, err)
	}
	return g.aead.Seal(nonce, nonce, plain, additionalData), nil
}

// Decrypt verifies and decrypts ciphertext produced by Encrypt.
// additionalData must match the value passed to Encrypt.
func (g *GCM) Decrypt(ciphertext, additionalData []byte) ([]byte, error) {
	if g == nil || g.aead == nil {
		return nil, ErrUninitialized
	}
	nonceSize := g.aead.NonceSize()
	if len(ciphertext) < nonceSize+g.aead.Overhead() {
		return nil, ErrCiphertextTooShort
	}
	nonce, sealed := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plain, err := g.aead.Open(nil, nonce, sealed, additionalData)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDecryptionFailed, err)
	}
	return plain, nil
}

// EncryptGCM encrypts and authenticates plain using AES-GCM with a random nonce
// prepended to the resulting ciphertext. additionalData may be nil.
// For repeated operations with the same key, prefer NewGCM to avoid re-expanding the key.
func EncryptGCM(key, plain, additionalData []byte) ([]byte, error) {
	g, err := NewGCM(key)
	if err != nil {
		return nil, err
	}
	return g.Encrypt(plain, additionalData)
}

// DecryptGCM verifies and decrypts ciphertext produced by EncryptGCM.
// additionalData must match the value passed to EncryptGCM.
// For repeated operations with the same key, prefer NewGCM to avoid re-expanding the key.
func DecryptGCM(key, ciphertext, additionalData []byte) ([]byte, error) {
	g, err := NewGCM(key)
	if err != nil {
		return nil, err
	}
	return g.Decrypt(ciphertext, additionalData)
}
