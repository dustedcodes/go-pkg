// Package webfile provides helpers for inspecting and hashing uploaded files.
package webfile

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
)

// DetectMimeType detects the media type of r by sniffing up to the first 512 bytes
// from the start of the stream (rather than trusting filename extensions), then
// resets the cursor to the beginning.
func DetectMimeType(r io.ReadSeeker) (string, error) {
	if r == nil {
		return "", errors.New("file cannot be nil")
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("error seeking file: %w", err)
	}

	buff := make([]byte, 512)
	n, err := io.ReadFull(r, buff)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", fmt.Errorf("error reading the first 512 bytes: %w", err)
	}

	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("error seeking file: %w", err)
	}

	return http.DetectContentType(buff[:n]), nil
}

// SHA256 streams r from the start into a lowercase hex-encoded SHA-256 digest,
// then resets the cursor to the beginning.
func SHA256(r io.ReadSeeker) (string, error) {
	return hashWithSalt(r, nil)
}

// HMACSHA256 streams r from the start into a lowercase hex-encoded HMAC-SHA256 digest
// keyed by key (which must be non-empty), then resets the cursor to the beginning.
func HMACSHA256(r io.ReadSeeker, key []byte) (string, error) {
	if r == nil {
		return "", errors.New("file cannot be nil")
	}
	if len(key) == 0 {
		return "", errors.New("key cannot be empty")
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("error seeking file: %w", err)
	}

	mac := hmac.New(sha256.New, key)
	if _, err := io.Copy(mac, r); err != nil {
		return "", fmt.Errorf("error reading file: %w", err)
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("error seeking file: %w", err)
	}
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func hashWithSalt(r io.ReadSeeker, salt []byte) (string, error) {
	if r == nil {
		return "", errors.New("file cannot be nil")
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("error seeking file: %w", err)
	}

	hasher := sha256.New()
	if _, err := io.Copy(hasher, r); err != nil {
		return "", fmt.Errorf("error reading file: %w", err)
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("error seeking file: %w", err)
	}

	if len(salt) > 0 {
		if _, err := hasher.Write(salt); err != nil {
			return "", fmt.Errorf("error hashing salt: %w", err)
		}
	}

	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// MimeType detects the media type of a multipart.File by inspecting its actual bytes
// rather than trusting the user-supplied filename extension, then resets the file cursor.
// Prefer DetectMimeType for any io.ReadSeeker without an unused FileHeader parameter.
func MimeType(f multipart.File, _ *multipart.FileHeader) (string, error) {
	return DetectMimeType(f)
}

// Hash streams the contents of a multipart.File into a SHA-256 hash (with optional salt),
// then resets the file cursor to the beginning.
// Prefer SHA256 or HMACSHA256 for any io.ReadSeeker without an unused FileHeader parameter.
func Hash(f multipart.File, _ *multipart.FileHeader, salt []byte) (string, error) {
	return hashWithSalt(f, salt)
}
