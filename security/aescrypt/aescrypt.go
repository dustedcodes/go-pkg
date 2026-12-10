// Package aescrypt provides authenticated AES-GCM (AEAD) encryption and decryption helpers.
//
// Each encryption uses a fresh random 96-bit nonce, prepended to the output
// (nonce || ciphertext || tag), via crypto/cipher.NewGCMWithRandomNonce, which is also
// approved in FIPS 140-only mode.
//
// Prefer NewGCM for repeated operations with the same key, or use EncryptGCM / DecryptGCM
// for one-shot encryption and decryption.
package aescrypt

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"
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
	// ErrCipher indicates an unexpected internal failure while setting up the AES-GCM cipher.
	ErrCipher = errors.New("aescrypt: cipher setup failed")
)

// GCM is a reusable, goroutine-safe AES-GCM (AEAD) cipher initialized once from a key.
type GCM struct {
	aead cipher.AEAD
}

// NewGCM validates key (16, 24, or 32 bytes for AES-128/192/256) and returns a reusable
// AES-GCM cipher. The key is expanded and copied, so later changes to key have no effect.
func NewGCM(key []byte) (*GCM, error) {
	switch len(key) {
	case 16, 24, 32:
	default:
		return nil, fmt.Errorf("%w (got %d)", ErrInvalidKeyLength, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("%w (creating AES cipher): %w", ErrCipher, err)
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, fmt.Errorf("%w (creating GCM): %w", ErrCipher, err)
	}
	return &GCM{aead: aead}, nil
}

// Encrypt encrypts and authenticates plain with a random nonce prepended to the ciphertext.
// additionalData may be nil. The output is len(plain)+28 bytes and never aliases plain.
// A key must not encrypt more than 2^32 messages, to keep the risk of a nonce collision
// negligible.
func (g *GCM) Encrypt(plain, additionalData []byte) ([]byte, error) {
	if g == nil || g.aead == nil {
		return nil, ErrUninitialized
	}
	//nolint:gosec // G407 false positive: NewGCMWithRandomNonce requires a nil nonce and generates a random one itself.
	return g.aead.Seal(nil, nil, plain, additionalData), nil
}

// Decrypt verifies and decrypts ciphertext produced by Encrypt.
// additionalData must match the value passed to Encrypt.
func (g *GCM) Decrypt(ciphertext, additionalData []byte) ([]byte, error) {
	if g == nil || g.aead == nil {
		return nil, ErrUninitialized
	}
	if len(ciphertext) < g.aead.Overhead() {
		return nil, ErrCiphertextTooShort
	}
	plain, err := g.aead.Open(nil, nil, ciphertext, additionalData)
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
