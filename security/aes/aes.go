// Package aes provides AES encryption and decryption helpers.
//
// Prefer EncryptGCM / DecryptGCM for authenticated encryption (AEAD).
// Encrypt / Decrypt use unauthenticated AES-CBC and must be paired with an
// Encrypt-then-MAC authentication layer (as done by security/token).
package aes

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"

	"github.com/dustedcodes/go-pkg/security/pkcs7"
	"github.com/dustedcodes/go-pkg/security/rng"
)

func validateKeyLength(key []byte) error {
	keyLen := len(key)
	if keyLen != 16 && keyLen != 24 && keyLen != 32 {
		return fmt.Errorf("encryption key must be either 16, 24 or 32 bytes long (got %d)", keyLen)
	}
	return nil
}

// Encrypt computes an AES-CBC ciphertext with PKCS#7 padding and a random prepended IV.
//
// Warning: AES-CBC does not provide integrity or authenticity. Pair with an HMAC
// (Encrypt-then-MAC) or use EncryptGCM for authenticated encryption.
func Encrypt(key, plain []byte) ([]byte, error) {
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
// Warning: AES-CBC does not authenticate ciphertext. Verify a MAC before calling Decrypt,
// or prefer EncryptGCM / DecryptGCM.
func Decrypt(key, scrambled []byte) ([]byte, error) {
	if err := validateKeyLength(key); err != nil {
		return nil, err
	}

	ivLen := aes.BlockSize
	if len(scrambled) < ivLen*2 {
		return nil, errors.New("ciphertext is too short")
	}

	iv := scrambled[:ivLen]
	encryptedBytes := scrambled[ivLen:]
	encryptedBytesLen := len(encryptedBytes)
	if encryptedBytesLen%aes.BlockSize != 0 {
		return nil, errors.New("ciphertext is not a multiple of the AES block size")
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
func EncryptGCM(key, plain, additionalData []byte) ([]byte, error) {
	if err := validateKeyLength(key); err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("error when creating new cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("error when creating GCM cipher: %w", err)
	}

	nonce := rng.GenerateBytes(gcm.NonceSize())
	return gcm.Seal(nonce, nonce, plain, additionalData), nil
}

// DecryptGCM verifies and decrypts ciphertext produced by EncryptGCM.
// additionalData must match the value passed to EncryptGCM.
func DecryptGCM(key, ciphertext, additionalData []byte) ([]byte, error) {
	if err := validateKeyLength(key); err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("error when creating new cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("error when creating GCM cipher: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize+gcm.Overhead() {
		return nil, errors.New("ciphertext is too short")
	}

	nonce, sealed := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plain, err := gcm.Open(nil, nonce, sealed, additionalData)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt and authenticate ciphertext: %w", err)
	}

	return plain, nil
}
