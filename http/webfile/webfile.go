// Package webfile provides helpers for inspecting and hashing uploaded files and streams.
// Any io.ReadSeeker (including multipart.File and *os.File) is supported.
package webfile

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
)

var (
	// ErrNilReader indicates that a nil io.ReadSeeker was passed.
	ErrNilReader = errors.New("webfile: reader must not be nil")
	// ErrEmptyKey indicates that an empty HMAC key was passed to HMACSHA256.
	ErrEmptyKey = errors.New("webfile: key must not be empty")
	// ErrSeek indicates that seeking the reader to the start failed.
	ErrSeek = errors.New("webfile: failed seeking reader")
	// ErrRead indicates that reading from the reader failed.
	ErrRead = errors.New("webfile: failed reading reader")
)

// DetectContentType detects the Content-Type (media type and optional charset) of r using
// http.DetectContentType by sniffing up to the first 512 bytes from the start of the stream
// (rather than trusting filename extensions), then resets the cursor to the beginning
// (including best-effort reset on read error).
func DetectContentType(r io.ReadSeeker) (string, error) {
	if r == nil {
		return "", ErrNilReader
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("%w: %w", ErrSeek, err)
	}

	var buf [512]byte
	var n int
	for n < len(buf) {
		k, err := r.Read(buf[n:])
		n += k
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			readErr := fmt.Errorf("%w (first 512 bytes): %w", ErrRead, err)
			if _, seekErr := r.Seek(0, io.SeekStart); seekErr != nil {
				return "", errors.Join(readErr, fmt.Errorf("%w: %w", ErrSeek, seekErr))
			}
			return "", readErr
		}
	}

	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("%w: %w", ErrSeek, err)
	}

	return http.DetectContentType(buf[:n]), nil
}

func hashReadSeeker(r io.ReadSeeker, h hash.Hash) (string, error) {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("%w: %w", ErrSeek, err)
	}
	if _, err := io.Copy(h, r); err != nil {
		readErr := fmt.Errorf("%w: %w", ErrRead, err)
		if _, seekErr := r.Seek(0, io.SeekStart); seekErr != nil {
			return "", errors.Join(readErr, fmt.Errorf("%w: %w", ErrSeek, seekErr))
		}
		return "", readErr
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("%w: %w", ErrSeek, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SHA256 streams r from the start into a lowercase hex-encoded SHA-256 digest,
// then resets the cursor to the beginning (including best-effort reset on read error).
func SHA256(r io.ReadSeeker) (string, error) {
	if r == nil {
		return "", ErrNilReader
	}
	return hashReadSeeker(r, sha256.New())
}

// HMACSHA256 streams r from the start into a lowercase hex-encoded HMAC-SHA256 digest
// keyed by key (which must be non-empty), then resets the cursor to the beginning
// (including best-effort reset on read error).
func HMACSHA256(r io.ReadSeeker, key []byte) (string, error) {
	if r == nil {
		return "", ErrNilReader
	}
	if len(key) == 0 {
		return "", ErrEmptyKey
	}
	return hashReadSeeker(r, hmac.New(sha256.New, key))
}
