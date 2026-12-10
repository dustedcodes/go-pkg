// Package webfile provides helpers for inspecting and hashing uploaded files and streams.
// Any io.ReadSeeker (including multipart.File and *os.File) is supported, and every
// function leaves the reader at offset 0 afterwards, so files can be inspected and then
// saved.
package webfile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
)

var (
	// ErrNilReader indicates that a nil io.ReadSeeker was passed.
	ErrNilReader = errors.New("webfile: reader must not be nil")
	// ErrSeek indicates that seeking the reader to the start failed.
	ErrSeek = errors.New("webfile: failed seeking reader")
	// ErrRead indicates that reading from the reader failed.
	ErrRead = errors.New("webfile: failed reading reader")
)

// sniffLen is the number of bytes http.DetectContentType considers.
const sniffLen = 512

// DetectContentType detects the Content-Type (media type and optional charset) of r using
// http.DetectContentType by sniffing up to the first 512 bytes from the start of the stream
// (rather than trusting filename extensions), then resets the cursor to the beginning
// (including best-effort reset on read error).
func DetectContentType(r io.ReadSeeker) (string, error) {
	var head []byte
	err := fromStart(r, func() (err error) {
		head, err = io.ReadAll(io.LimitReader(r, sniffLen))
		return err
	})
	if err != nil {
		return "", err
	}
	return http.DetectContentType(head), nil
}

// SHA256 streams r from the start into a lowercase hex-encoded SHA-256 digest,
// then resets the cursor to the beginning (including best-effort reset on read error).
func SHA256(r io.ReadSeeker) (string, error) {
	h := sha256.New()
	err := fromStart(r, func() error {
		_, err := io.Copy(h, r)
		return err
	})
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// fromStart seeks r to the start, runs read, and seeks back to the start, even if read
// fails. A read error is wrapped in ErrRead and a seek error in ErrSeek; if both fail,
// both are joined.
func fromStart(r io.ReadSeeker, read func() error) error {
	if r == nil {
		return ErrNilReader
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("%w: %w", ErrSeek, err)
	}
	var readErr error
	if err := read(); err != nil {
		readErr = fmt.Errorf("%w: %w", ErrRead, err)
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return errors.Join(readErr, fmt.Errorf("%w: %w", ErrSeek, err))
	}
	return readErr
}
