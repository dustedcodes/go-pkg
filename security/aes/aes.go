// Package aes provides AES encryption and decryption helpers.
//
// Prefer NewGCM or EncryptGCM / DecryptGCM for authenticated encryption (AEAD).
// EncryptCBC / DecryptCBC (and deprecated Encrypt / Decrypt) use unauthenticated AES-CBC
// and must be paired with an Encrypt-then-MAC authentication layer.
package aes

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"

	"github.com/dustedcodes/go-pkg/security/pkcs7"
	"github.com/dustedcodes/go-pkg/security/rng"
)

// BlockSize is the AES block size in bytes (re-exported from crypto/aes).
const BlockSize = aes.BlockSize

var (
	// ErrInvalidKeyLength indicates that an AES key is not 16, 24, or 32 bytes long.
	ErrInvalidKeyLength = errors.New("aes: encryption key must be 16, 24, or 32 bytes long")
	// ErrCiphertextTooShort indicates that the ciphertext is shorter than the minimum valid length.
	ErrCiphertextTooShort = errors.New("aes: ciphertext is too short")
	// ErrInvalidBlockAlignment indicates that an AES-CBC ciphertext is not a multiple of BlockSize.
	ErrInvalidBlockAlignment = errors.New("aes: ciphertext is not a multiple of the AES block size")
	// ErrDecryptionFailed indicates that AES-GCM authentication or decryption failed.
	ErrDecryptionFailed = errors.New("aes: failed to decrypt and authenticate ciphertext")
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
		return nil, fmt.Errorf("error when creating new cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("error when creating GCM cipher: %w", err)
	}
	return &GCM{aead: aead}, nil
}

// Encrypt encrypts and authenticates plain with a random nonce prepended to the ciphertext.
// additionalData may be nil.
func (g *GCM) Encrypt(plain, additionalData []byte) ([]byte, error) {
	if g == nil || g.aead == nil {
		return nil, errors.New("aes: GCM cipher is not initialized")
	}
	nonce := rng.GenerateBytes(g.aead.NonceSize())
	return g.aead.Seal(nonce, nonce, plain, additionalData), nil
}

// Decrypt verifies and decrypts ciphertext produced by Encrypt.
// additionalData must match the value passed to Encrypt.
func (g *GCM) Decrypt(ciphertext, additionalData []byte) ([]byte, error) {
	if g == nil || g.aead == nil {
		return nil, errors.New("aes: GCM cipher is not initialized")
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

// Encrypt computes an AES-CBC ciphertext with PKCS#7 padding and a random prepended IV.
//
// Deprecated: AES-CBC does not provide integrity or authenticity. Use NewGCM or EncryptGCM
// for authenticated encryption (AEAD), or EncryptCBC when pairing explicitly with Encrypt-then-MAC.
func Encrypt(key, plain []byte) ([]byte, error) {
	return EncryptCBC(key, plain)
}

// EncryptCBC computes an unauthenticated AES-CBC ciphertext with PKCS#7 padding and a
// random prepended IV. Callers MUST authenticate the returned ciphertext (Encrypt-then-MAC).
func EncryptCBC(key, plain []byte) ([]byte, error) {
	if err := validateKeyLength(key); err != nil {
		return nil, err
	}

	paddedPlain, err := pkcs7.Pad(plain, aes.BlockSize)
	if err != nil {
		return nil, fmt.Errorf("error when padding message with PKCS7: %w", err)
	}
	encryptedLen := len(paddedPlain)

	ivLen := aes.BlockSize
	iv := rng.GenerateBytes(ivLen)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("error when creating new cipher: %w", err)
	}

	mode := cipher.NewCBCEncrypter(block, iv)
	encrypted := make([]byte, encryptedLen)
	mode.CryptBlocks(encrypted, paddedPlain)

	result := make([]byte, ivLen+encryptedLen)
	copy(result[:ivLen], iv)
	copy(result[ivLen:], encrypted)

	return result, nil
}

// Decrypt reverts an AES-CBC ciphertext (with prepended IV and PKCS#7 padding) into plaintext.
//
// Deprecated: AES-CBC does not authenticate ciphertext. Use NewGCM or DecryptGCM for
// authenticated decryption (AEAD), or DecryptCBC after verifying an Encrypt-then-MAC tag.
func Decrypt(key, scrambled []byte) ([]byte, error) {
	return DecryptCBC(key, scrambled)
}

// DecryptCBC reverts an unauthenticated AES-CBC ciphertext (with prepended IV and PKCS#7 padding)
// into plaintext. Callers MUST verify a MAC over scrambled before calling DecryptCBC.
func DecryptCBC(key, scrambled []byte) ([]byte, error) {
	if err := validateKeyLength(key); err != nil {
		return nil, err
	}

	ivLen := aes.BlockSize
	if len(scrambled) < ivLen*2 {
		return nil, ErrCiphertextTooShort
	}

	iv := scrambled[:ivLen]
	encryptedBytes := scrambled[ivLen:]
	encryptedBytesLen := len(encryptedBytes)
	if encryptedBytesLen%aes.BlockSize != 0 {
		return nil, ErrInvalidBlockAlignment
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("error when creating new cipher: %w", err)
	}

	mode := cipher.NewCBCDecrypter(block, iv)
	paddedPlain := make([]byte, encryptedBytesLen)
	mode.CryptBlocks(paddedPlain, encryptedBytes)

	plain, err := pkcs7.Unpad(paddedPlain, aes.BlockSize)
	if err != nil {
		return nil, fmt.Errorf("error when un-padding message with PKCS7: %w", err)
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
