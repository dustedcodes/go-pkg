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
type HashFactory = func() hash.Hash

var (
	// ErrEmptyKey indicates that an HMAC signing key is empty.
	ErrEmptyKey = errors.New("sig: signing key must not be empty")
	// ErrNilHasher indicates that a nil HashFactory was provided.
	ErrNilHasher = errors.New("sig: hash factory must not be nil")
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
	if hasher == nil {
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

// Sign computes the HMAC signature of msg.
// Returns ErrUninitialized if s is nil or zero-initialized.
func (s *Signer) Sign(msg []byte) ([]byte, error) {
	if !s.isReady() {
		return nil, ErrUninitialized
	}
	return Compute(s.hasher, s.key, msg), nil
}

// SignReader streams r into the HMAC and returns the computed signature.
func (s *Signer) SignReader(r io.Reader) ([]byte, error) {
	if !s.isReady() {
		return nil, ErrUninitialized
	}
	if r == nil {
		return nil, errors.New("sig: reader must not be nil")
	}
	mac := hmac.New(s.hasher, s.key)
	if _, err := io.Copy(mac, r); err != nil {
		return nil, fmt.Errorf("sig: failed reading message: %w", err)
	}
	return mac.Sum(nil), nil
}

// Verify checks signature against msg in constant time.
// Returns false without panicking if s is nil or zero-initialized.
func (s *Signer) Verify(msg, signature []byte) bool {
	if !s.isReady() {
		return false
	}
	return Validate(s.hasher, s.key, msg, signature)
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

// Compute calculates an HMAC signature for a given non-nil hashing function, key, and message.
//
// Caution: Compute accepts empty keys per RFC 2104; prefer New or NewSHA256 to reject empty
// keys at startup and avoid key/msg argument transposition.
func Compute(hasher HashFactory, key, msg []byte) []byte {
	mac := hmac.New(hasher, key)
	if _, err := mac.Write(msg); err != nil {
		panic(fmt.Errorf("error generating HMAC hash: %w", err))
	}
	return mac.Sum(nil)
}

// Validate verifies an existing HMAC signature in constant time.
// hasher must be non-nil. Prefer New or NewSHA256 to reject empty keys at startup.
func Validate(hasher HashFactory, key, msg, signature []byte) bool {
	actualSignature := Compute(hasher, key, msg)
	return hmac.Equal(signature, actualSignature)
}

// ComputeSHA256 calculates an HMAC-SHA256 signature for a given key and message.
// Prefer NewSHA256 to reject empty keys at startup.
func ComputeSHA256(key, msg []byte) []byte {
	return Compute(sha256.New, key, msg)
}

// ValidateSHA256 verifies an existing HMAC-SHA256 signature in constant time.
// Prefer NewSHA256 to reject empty keys at startup.
func ValidateSHA256(key, msg, signature []byte) bool {
	return Validate(sha256.New, key, msg, signature)
}
