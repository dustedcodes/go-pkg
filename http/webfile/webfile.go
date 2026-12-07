// Package webfile provides helpers for inspecting and hashing uploaded multipart files.
package webfile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
)

// MimeType detects the media type of a multipart.File by inspecting its actual bytes
// rather than trusting the user-supplied filename extension, then resets the file cursor.
func MimeType(f multipart.File, _ *multipart.FileHeader) (string, error) {
	if f == nil {
		return "", errors.New("file cannot be nil")
	}

	buff := make([]byte, 512)
	n, err := f.Read(buff)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("error reading the first 512 bytes: %w", err)
	}

	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("error seeking file: %w", err)
	}

	return http.DetectContentType(buff[:n]), nil
}

// Hash streams the contents of a multipart.File into a SHA-256 hash (with optional salt),
// then resets the file cursor to the beginning.
func Hash(f multipart.File, _ *multipart.FileHeader, salt []byte) (string, error) {
	if f == nil {
		return "", errors.New("file cannot be nil")
	}

	hasher := sha256.New()
	if _, err := io.Copy(hasher, f); err != nil {
		return "", fmt.Errorf("error reading file: %w", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("error seeking file: %w", err)
	}

	if len(salt) > 0 {
		if _, err := hasher.Write(salt); err != nil {
			return "", fmt.Errorf("error hashing salt: %w", err)
		}
	}

	return hex.EncodeToString(hasher.Sum(nil)), nil
}
