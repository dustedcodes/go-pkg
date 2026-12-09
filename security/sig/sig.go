// Package sig provides HMAC signature computation and constant-time verification.
package sig

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
)

// HashFactory creates a new hash.Hash.
type HashFactory func() hash.Hash

var (
	// ErrEmptyKey indicates that an HMAC signing key is empty.
	ErrEmptyKey = errors.New("sig: signing key must not be empty")
	// ErrNilHasher indicates that a nil HashFactory (or one returning a nil hash.Hash) was provided.
	ErrNilHasher = errors.New("sig: hash factory must not be nil")
	// ErrNilReader indicates that a nil io.Reader was passed to SignReader.
	ErrNilReader = errors.New("sig: reader must not be nil")
	// ErrRead indicates that reading the message from the io.Reader passed to SignReader failed.
	ErrRead = errors.New("sig: failed reading message")
	// ErrUninitialized indicates that a nil or zero-value Signer was used without calling New/NewSHA256.
	ErrUninitialized = errors.New("sig: signer is not initialized")
)

// Signer computes and verifies HMAC signatures using a validated, cloned key.
// It is safe for concurrent use.
type Signer struct {
	hasher HashFactory
	key    []byte
}

// New constructs a Signer for the given hash factory and non-empty HMAC key.
// The key slice is cloned so later mutations by the caller do not affect the Signer.
func New(hasher HashFactory, key []byte) (*Signer, error) {
	if hasher == nil || hasher() == nil {
		return nil, ErrNilHasher
	}
	if len(key) == 0 {
		return nil, ErrEmptyKey
	}
	return &Signer{
		hasher: hasher,
		key:    bytes.Clone(key),
	}, nil
}

// NewSHA256 constructs an HMAC-SHA256 Signer for the given non-empty key.
func NewSHA256(key []byte) (*Signer, error) {
	return New(sha256.New, key)
}

func (s *Signer) isReady() bool {
	return s != nil && s.hasher != nil && len(s.key) > 0
}

func (s *Signer) compute(msg []byte) []byte {
	mac := hmac.New(s.hasher, s.key)
	_, _ = mac.Write(msg)
	return mac.Sum(nil)
}

// Sign computes the HMAC signature of msg.
// Returns ErrUninitialized if s is nil or zero-initialized.
func (s *Signer) Sign(msg []byte) ([]byte, error) {
	if !s.isReady() {
		return nil, ErrUninitialized
	}
	return s.compute(msg), nil
}

// SignHex computes the lowercase hex-encoded HMAC signature of msg.
// Returns ErrUninitialized if s is nil or zero-initialized.
func (s *Signer) SignHex(msg []byte) (string, error) {
	mac, err := s.Sign(msg)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(mac), nil
}

// SignReader streams r into the HMAC and returns the computed signature.
// Returns ErrUninitialized if s is nil or zero-initialized, or ErrNilReader if r is nil.
func (s *Signer) SignReader(r io.Reader) ([]byte, error) {
	if !s.isReady() {
		return nil, ErrUninitialized
	}
	if r == nil {
		return nil, ErrNilReader
	}
	mac := hmac.New(s.hasher, s.key)
	if _, err := io.Copy(mac, r); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRead, err)
	}
	return mac.Sum(nil), nil
}

// Verify checks signature against msg in constant time.
// Returns false without panicking if s is nil or zero-initialized.
func (s *Signer) Verify(msg, signature []byte) bool {
	if !s.isReady() {
		return false
	}
	return hmac.Equal(signature, s.compute(msg))
}

// VerifyHex decodes a hex-encoded signature and verifies it against msg in constant time.
// Returns false without panicking if s is nil or zero-initialized.
func (s *Signer) VerifyHex(msg []byte, hexSig string) bool {
	if !s.isReady() {
		return false
	}
	rawSig, err := hex.DecodeString(hexSig)
	if err != nil {
		return false
	}
	return s.Verify(msg, rawSig)
}
