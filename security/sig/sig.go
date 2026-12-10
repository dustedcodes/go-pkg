// Package sig provides HMAC signature computation and constant-time verification.
//
// Only SHA-2 and SHA-3 hash functions are supported, and keys must be at least
// MinKeyLength bytes, which also keeps every Signer usable in FIPS 140-only mode.
package sig

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
)

// MinKeyLength is the minimum HMAC key length in bytes (128 bits) accepted by New. It is
// above the 112-bit minimum that FIPS 140-only mode enforces for HMAC keys.
const MinKeyLength = 16

var (
	// ErrKeyTooShort indicates that an HMAC key is shorter than MinKeyLength.
	ErrKeyTooShort = errors.New("sig: signing key is too short")
	// ErrUnsupportedHash indicates that New was given a hash function other than SHA-256,
	// SHA-384, SHA-512, SHA-512/256, SHA3-256, SHA3-384, or SHA3-512.
	ErrUnsupportedHash = errors.New("sig: unsupported hash function")
	// ErrNilReader indicates that a nil io.Reader was passed to SignReader or VerifyReader.
	ErrNilReader = errors.New("sig: reader must not be nil")
	// ErrRead indicates that reading the message from the io.Reader passed to SignReader or
	// VerifyReader failed.
	ErrRead = errors.New("sig: failed reading message")
	// ErrUninitialized indicates that a nil or zero-value Signer was used without calling New.
	ErrUninitialized = errors.New("sig: signer is not initialized")
)

// Signer computes and verifies HMAC signatures using a validated, copied key.
// It is safe for concurrent use.
type Signer struct {
	newHash func() hash.Hash
	key     []byte
}

// New returns a Signer computing HMAC with alg (crypto.SHA256, crypto.SHA384,
// crypto.SHA512, crypto.SHA512_256, crypto.SHA3_256, crypto.SHA3_384, or
// crypto.SHA3_512) and key. The key is copied, so later changes to key have no effect.
// Returns ErrUnsupportedHash for any other alg, including MD5 and SHA-1, and
// ErrKeyTooShort if key is shorter than MinKeyLength.
func New(alg crypto.Hash, key []byte) (*Signer, error) {
	newHash, ok := hashFuncs[alg]
	if !ok {
		return nil, fmt.Errorf("%w: %v", ErrUnsupportedHash, alg)
	}
	if len(key) < MinKeyLength {
		return nil, fmt.Errorf("%w: got %d bytes, need at least %d", ErrKeyTooShort, len(key), MinKeyLength)
	}
	return &Signer{newHash: newHash, key: bytes.Clone(key)}, nil
}

// hashFuncs lists the supported hash functions.
var hashFuncs = map[crypto.Hash]func() hash.Hash{
	crypto.SHA256:     sha256.New,
	crypto.SHA384:     sha512.New384,
	crypto.SHA512:     sha512.New,
	crypto.SHA512_256: sha512.New512_256,
	crypto.SHA3_256:   func() hash.Hash { return sha3.New256() },
	crypto.SHA3_384:   func() hash.Hash { return sha3.New384() },
	crypto.SHA3_512:   func() hash.Hash { return sha3.New512() },
}

// Sign computes the HMAC signature of msg.
// Returns ErrUninitialized if s is nil or zero-initialized.
func (s *Signer) Sign(msg []byte) ([]byte, error) {
	if !s.isReady() {
		return nil, ErrUninitialized
	}
	return s.sum(bytes.NewReader(msg))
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
// Returns ErrUninitialized if s is nil or zero-initialized, ErrNilReader if r is nil, or
// an error wrapping ErrRead if reading r fails.
func (s *Signer) SignReader(r io.Reader) ([]byte, error) {
	if !s.isReady() {
		return nil, ErrUninitialized
	}
	if r == nil {
		return nil, ErrNilReader
	}
	return s.sum(r)
}

// Verify checks signature against msg in constant time.
// Returns false without panicking if s is nil or zero-initialized.
func (s *Signer) Verify(msg, signature []byte) bool {
	mac, err := s.Sign(msg)
	return err == nil && hmac.Equal(signature, mac)
}

// VerifyHex decodes a hex-encoded signature (either case) and verifies it against msg in
// constant time. Returns false without panicking if s is nil or zero-initialized.
func (s *Signer) VerifyHex(msg []byte, hexSig string) bool {
	rawSig, err := hex.DecodeString(hexSig)
	return err == nil && s.Verify(msg, rawSig)
}

// VerifyReader streams r into the HMAC and checks signature against it in constant time.
// It returns (true, nil) only if the signature matches, and (false, nil) if it does not.
// Returns ErrUninitialized if s is nil or zero-initialized, ErrNilReader if r is nil, or
// an error wrapping ErrRead if reading r fails.
func (s *Signer) VerifyReader(r io.Reader, signature []byte) (bool, error) {
	mac, err := s.SignReader(r)
	if err != nil {
		return false, err
	}
	return hmac.Equal(signature, mac), nil
}

// isReady reports whether s was constructed by New.
func (s *Signer) isReady() bool {
	return s != nil && s.newHash != nil && len(s.key) >= MinKeyLength
}

// sum returns the HMAC of everything read from r.
func (s *Signer) sum(r io.Reader) ([]byte, error) {
	mac := hmac.New(s.newHash, s.key)
	if _, err := io.Copy(mac, r); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRead, err)
	}
	return mac.Sum(nil), nil
}
