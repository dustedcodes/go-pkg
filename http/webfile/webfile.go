// Package webfile provides helpers for inspecting and hashing uploaded files and streams.
// Any io.ReadSeeker (including multipart.File and *os.File) is supported.
package webfile

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// DetectContentType detects the Content-Type (media type and optional charset) of r using
// http.DetectContentType by sniffing up to the first 512 bytes from the start of the stream
// (rather than trusting filename extensions), then resets the cursor to the beginning
// (including best-effort reset on read error).
func DetectContentType(r io.ReadSeeker) (string, error) {
	if r == nil {
		return "", errors.New("file cannot be nil")
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("error seeking file: %w", err)
	}

	buff := make([]byte, 512)
	n, err := io.ReadFull(r, buff)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		readErr := fmt.Errorf("error reading the first 512 bytes: %w", err)
		if _, seekErr := r.Seek(0, io.SeekStart); seekErr != nil {
			return "", errors.Join(readErr, fmt.Errorf("error seeking file: %w", seekErr))
		}
		return "", readErr
	}

	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("error seeking file: %w", err)
	}

	return http.DetectContentType(buff[:n]), nil
}

// SHA256 streams r from the start into a lowercase hex-encoded SHA-256 digest,
// then resets the cursor to the beginning (including best-effort reset on read error).
func SHA256(r io.ReadSeeker) (string, error) {
	if r == nil {
		return "", errors.New("file cannot be nil")
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("error seeking file: %w", err)
	}

	hasher := sha256.New()
	if _, err := io.Copy(hasher, r); err != nil {
		readErr := fmt.Errorf("error reading file: %w", err)
		if _, seekErr := r.Seek(0, io.SeekStart); seekErr != nil {
			return "", errors.Join(readErr, fmt.Errorf("error seeking file: %w", seekErr))
		}
		return "", readErr
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("error seeking file: %w", err)
	}

	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// HMACSHA256 streams r from the start into a lowercase hex-encoded HMAC-SHA256 digest
// keyed by key (which must be non-empty), then resets the cursor to the beginning
// (including best-effort reset on read error).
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
		readErr := fmt.Errorf("error reading file: %w", err)
		if _, seekErr := r.Seek(0, io.SeekStart); seekErr != nil {
			return "", errors.Join(readErr, fmt.Errorf("error seeking file: %w", seekErr))
		}
		return "", readErr
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("error seeking file: %w", err)
	}
	return hex.EncodeToString(mac.Sum(nil)), nil
}
