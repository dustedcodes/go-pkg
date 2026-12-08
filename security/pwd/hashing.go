// Package pwd provides password hashing, verification, and password policy validation.
package pwd

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/dustedcodes/go-pkg/encoding/base62"
	"github.com/dustedcodes/go-pkg/security/compare"
	"github.com/dustedcodes/go-pkg/security/rng"
	"golang.org/x/crypto/argon2"
)

// ------------------
// Private Types
// ------------------

// saltFunc generates a new salt.
type saltFunc = func(int) ([]byte, error)

// hashFunc computes a hash of a given password and salt.
type hashFunc = func(password, salt []byte) []byte

// hashFuncFactory creates a hashFunc from a given strategy.
type hashFuncFactory = func(strategy string) (hashFunc, error)

// parseHashFunc parses a password hash.
type parseHashFunc = func(passwordHash string) (*passwordHash, error)

// Type to represent a password hash.
type passwordHash struct {
	salt       []byte
	hash       []byte
	strategy   string
	base64Salt string
	base64Hash string
}

// Returns the string representation of a passwordHash.
// Use this value to store in a database.
func (pwdh *passwordHash) String() string {
	return fmt.Sprintf(
		"%s.%s.%s",
		pwdh.strategy,
		pwdh.base64Salt,
		pwdh.base64Hash)
}

// ------------------
// Settings
// ------------------

const (
	// Current default hashing strategy: Argon2id with 64 MiB memory, 3 iterations, 2 threads, 32-byte key.
	defaultStrategy = "argon2id/65536/3/2/32"

	// Bounds to prevent CPU or memory DoS from malformed stored strategies.
	minHashLen       = 1
	maxHashLen       = 256
	minPBKDF2Iter    = 1
	maxPBKDF2Iter    = 10_000_000
	minArgon2MemKiB  = 1024      // 1 MiB
	maxArgon2MemKiB  = 1_048_576 // 1 GiB
	minArgon2Time    = 1
	maxArgon2Time    = 64
	minArgon2Threads = 1
	maxArgon2Threads = 64
	minArgon2KeyLen  = 16
)

// Map of currently supported hashing strategies.
var supportedStrategies = map[string]hashFuncFactory{
	"argon2id": createArgon2idFn,
	"pbkdf2":   createPbkdf2Fn,
}

// ------------------
// Private helper functions
// ------------------

// Factory method to create the Argon2id key derivation function.
// Format: argon2id/<memoryKiB>/<time>/<threads>/<keyLen>
func createArgon2idFn(strategy string) (hashFunc, error) {
	errInvalidStrategy := errors.New("invalid strategy, cannot create Argon2id hashing function")

	const expectedArgs = 5
	args := strings.Split(strategy, "/")
	if len(args) != expectedArgs || args[0] != "argon2id" {
		return nil, errInvalidStrategy
	}

	mem, err := strconv.ParseUint(args[1], 10, 32)
	if err != nil || mem < minArgon2MemKiB || mem > maxArgon2MemKiB {
		return nil, errInvalidStrategy
	}
	timeCost, err := strconv.ParseUint(args[2], 10, 32)
	if err != nil || timeCost < minArgon2Time || timeCost > maxArgon2Time {
		return nil, errInvalidStrategy
	}
	threads, err := strconv.ParseUint(args[3], 10, 8)
	if err != nil || threads < minArgon2Threads || threads > maxArgon2Threads {
		return nil, errInvalidStrategy
	}
	keyLen, err := strconv.ParseUint(args[4], 10, 32)
	if err != nil || keyLen < minArgon2KeyLen || keyLen > maxHashLen {
		return nil, errInvalidStrategy
	}

	m := uint32(mem)
	t := uint32(timeCost)
	p := uint8(threads)
	l := uint32(keyLen)

	return func(password, salt []byte) []byte {
		return argon2.IDKey(password, salt, t, m, p, l)
	}, nil
}

// Factory method to create the PBKDF2 key stretching algorithm.
func createPbkdf2Fn(strategy string) (hashFunc, error) {
	errInvalidStrategy := errors.New("invalid strategy, cannot create PBKDF2 hashing function")

	// PBKDF2 has 4 required parameters:
	// 1. Identifier string (pbkdf2)
	// 2. The underlying hashing algorithm (e.g. hmacsha256)
	// 3. The length of the resulting hash (base62 encoded)
	// 4. The number of iterations to stretch the key (base62 encoded)
	const expectedArgs = 4
	args := strings.Split(strategy, "/")
	if len(args) != expectedArgs || args[0] != "pbkdf2" {
		return nil, errInvalidStrategy
	}

	hashFuncName, encHashLength, encIterations := args[1], args[2], args[3]

	// Currently only HMAC-SHA256 supported:
	if hashFuncName != "hmacsha256" {
		return nil, errInvalidStrategy
	}

	hashLength, err := base62.Decode(encHashLength)
	if err != nil || hashLength < minHashLen || hashLength > maxHashLen {
		return nil, errInvalidStrategy
	}

	iterations, err := base62.Decode(encIterations)
	if err != nil || iterations < minPBKDF2Iter || iterations > maxPBKDF2Iter {
		return nil, errInvalidStrategy
	}

	computeHash := func(password, salt []byte) []byte {
		dk, keyErr := pbkdf2.Key(sha256.New, string(password), salt, iterations, hashLength)
		if keyErr != nil {
			panic(fmt.Errorf("failed to derive PBKDF2 key: %w", keyErr))
		}
		return dk
	}
	return computeHash, nil
}

// Factory method which generates the correct hashing function based on the given strategy.
func createPasswordHashingStrategy(strategy string) (hashFunc, error) {
	errInvalidStrategy := errors.New("invalid strategy, cannot create password hashing function")
	if strategy == "" {
		return nil, errInvalidStrategy
	}

	algo, _, _ := strings.Cut(strategy, "/")
	if createHash, ok := supportedStrategies[algo]; ok {
		return createHash(strategy)
	}

	return nil, errInvalidStrategy
}

func parsePasswordHash(pwdh string) (*passwordHash, error) {
	errInvalidPwdh := errors.New("invalid password hash format")

	// If the hash doesn't consist of 3 parts (strategy, salt, hash) then it's invalid.
	if pwdh == "" {
		return nil, errInvalidPwdh
	}

	const expectedParts = 3
	actualParams := strings.Split(pwdh, ".")
	if len(actualParams) != expectedParts {
		return nil, errInvalidPwdh
	}

	// Get the strategy, encoded salt and encoded hash in the correct order.
	strategy, encSalt, encHash := actualParams[0], actualParams[1], actualParams[2]

	// Reject CR/LF explicitly since base64.Strict() ignores newlines.
	if strings.ContainsAny(encSalt, "\r\n") || strings.ContainsAny(encHash, "\r\n") {
		return nil, errInvalidPwdh
	}

	// If the salt is not valid non-empty strict base64 then it's an invalid hash.
	salt, err := base64.StdEncoding.Strict().DecodeString(encSalt)
	if err != nil || len(salt) == 0 {
		return nil, errInvalidPwdh
	}

	// If the hash is not valid non-empty strict base64 then it's an invalid hash.
	hash, err := base64.StdEncoding.Strict().DecodeString(encHash)
	if err != nil || len(hash) == 0 {
		return nil, errInvalidPwdh
	}

	return &passwordHash{
		salt:       salt,
		hash:       hash,
		strategy:   strategy,
		base64Salt: encSalt,
		base64Hash: encHash,
	}, nil
}

// ------------------
// Hash Generator
// ------------------

// Argon2Params configures the Argon2id cost parameters for password hashing.
type Argon2Params struct {
	MemoryKiB uint32
	Time      uint32
	Threads   uint8
	KeyLen    uint32
}

// DefaultArgon2Params returns the default Argon2id parameters:
// 64 MiB memory, 3 iterations, 2 threads, and a 32-byte key.
func DefaultArgon2Params() Argon2Params {
	return Argon2Params{
		MemoryKiB: 65536,
		Time:      3,
		Threads:   2,
		KeyLen:    32,
	}
}

// Strategy validates p against safe Argon2id bounds and formats it as a strategy string.
func (p Argon2Params) Strategy() (string, error) {
	if p.MemoryKiB < minArgon2MemKiB || p.MemoryKiB > maxArgon2MemKiB {
		return "", fmt.Errorf("pwd: MemoryKiB must be in [%d, %d], got %d", minArgon2MemKiB, maxArgon2MemKiB, p.MemoryKiB)
	}
	if p.Time < minArgon2Time || p.Time > maxArgon2Time {
		return "", fmt.Errorf("pwd: Time must be in [%d, %d], got %d", minArgon2Time, maxArgon2Time, p.Time)
	}
	if p.Threads < minArgon2Threads || p.Threads > maxArgon2Threads {
		return "", fmt.Errorf("pwd: Threads must be in [%d, %d], got %d", minArgon2Threads, maxArgon2Threads, p.Threads)
	}
	if p.KeyLen < minArgon2KeyLen || p.KeyLen > maxHashLen {
		return "", fmt.Errorf("pwd: KeyLen must be in [%d, %d], got %d", minArgon2KeyLen, maxHashLen, p.KeyLen)
	}
	return fmt.Sprintf("argon2id/%d/%d/%d/%d", p.MemoryKiB, p.Time, p.Threads, p.KeyLen), nil
}

var (
	// ErrEmptyPassword is returned by Hash / (*Hasher).Hash when the provided password is empty.
	ErrEmptyPassword = errors.New("pwd: password must not be empty")
	// ErrUninitialized is returned when a nil *Hasher is used.
	ErrUninitialized = errors.New("pwd: hasher is nil")
)

// Hash generates a salted password hash using the default Argon2id strategy.
// It returns ErrEmptyPassword if password is empty (since empty passwords are
// always rejected by Verify / (*Validator).Verify).
func Hash(password string) (string, error) {
	return NewHasher().Hash(password)
}

// Verify checks whether password matches passwordHash using the default validator
// and reports whether the stored hash uses an outdated strategy and should be re-hashed.
func Verify(password, passwordHash string) (ok, needsUpgrade bool) {
	return NewValidator().Verify(password, passwordHash)
}

// Hasher computes salted password hashes using the configured hashing strategy.
// A zero-value Hasher uses the default Argon2id strategy and CSPRNG salt generator.
type Hasher struct {
	generateSalt saltFunc
	computeHash  hashFunc
	strategy     string
}

func newHasher(
	generateSalt saltFunc,
	computeHashFactory hashFuncFactory,
	strategy string,
) *Hasher {
	computeHash, err := computeHashFactory(strategy)
	if err != nil {
		panic(fmt.Errorf("failed to create a hash function: %w", err))
	}

	return &Hasher{
		generateSalt: generateSalt,
		computeHash:  computeHash,
		strategy:     strategy,
	}
}

func (h *Hasher) computePasswordHash(password string) (*passwordHash, error) {
	if h == nil {
		return nil, ErrUninitialized
	}
	if password == "" {
		return nil, ErrEmptyPassword
	}
	generateSalt := h.generateSalt
	if generateSalt == nil {
		generateSalt = rng.Bytes
	}
	strategy := h.strategy
	if strategy == "" {
		strategy = defaultStrategy
	}
	computeHash := h.computeHash
	if computeHash == nil {
		var err error
		computeHash, err = createPasswordHashingStrategy(strategy)
		if err != nil {
			return nil, fmt.Errorf("failed to create a hash function: %w", err)
		}
	}

	salt, err := generateSalt(32)
	if err != nil {
		return nil, fmt.Errorf("failed to generate salt: %w", err)
	}
	hash := computeHash([]byte(password), salt)

	return &passwordHash{
		salt:       salt,
		hash:       hash,
		strategy:   strategy,
		base64Salt: base64.StdEncoding.EncodeToString(salt),
		base64Hash: base64.StdEncoding.EncodeToString(hash),
	}, nil
}

// Hash generates a salted password hash string suitable for storage.
// Returns ErrUninitialized if h is nil or ErrEmptyPassword if password is empty.
func (h *Hasher) Hash(password string) (string, error) {
	pwdh, err := h.computePasswordHash(password)
	if err != nil {
		return "", err
	}
	return pwdh.String(), nil
}

// NewHasher creates a new Hasher instance using the default Argon2id hashing strategy.
func NewHasher() *Hasher {
	return newHasher(
		rng.Bytes,
		createPasswordHashingStrategy,
		defaultStrategy)
}

// NewHasherWithParams creates a Hasher configured with validated Argon2id parameters.
func NewHasherWithParams(params Argon2Params) (*Hasher, error) {
	strategy, err := params.Strategy()
	if err != nil {
		return nil, err
	}
	computeHash, err := createPasswordHashingStrategy(strategy)
	if err != nil {
		return nil, err
	}
	return &Hasher{
		generateSalt: rng.Bytes,
		computeHash:  computeHash,
		strategy:     strategy,
	}, nil
}

// ------------------
// Hash Validator
// ------------------

// Validator verifies plaintext passwords against stored password hashes.
// A zero-value Validator uses the default parser and Argon2id target strategy.
type Validator struct {
	parseHash          parseHashFunc
	computeHashFactory hashFuncFactory
	defaultStrategy    string
}

func newValidator(
	parseHash parseHashFunc,
	computeHashFactory hashFuncFactory,
	defaultStrategy string,
) *Validator {
	return &Validator{
		parseHash:          parseHash,
		computeHashFactory: computeHashFactory,
		defaultStrategy:    defaultStrategy,
	}
}

func (v *Validator) validatePassword(p string, pwdh *passwordHash) (ok, needsUpgrade bool) {
	if v == nil || p == "" || pwdh == nil {
		return false, false
	}
	computeHashFactory := v.computeHashFactory
	if computeHashFactory == nil {
		computeHashFactory = createPasswordHashingStrategy
	}
	targetStrategy := v.defaultStrategy
	if targetStrategy == "" {
		targetStrategy = defaultStrategy
	}

	// Get the hashing function.
	computeHash, err := computeHashFactory(pwdh.strategy)
	if err != nil {
		return false, false
	}

	// Compute the actual hash.
	computedHash := computeHash([]byte(p), pwdh.salt)

	// Set return values and finish.
	ok = compare.NonEmptyBytes(pwdh.hash, computedHash)
	needsUpgrade = ok && pwdh.strategy != targetStrategy
	return ok, needsUpgrade
}

// Verify checks whether password matches passwordHash and reports whether
// the stored hash uses an outdated strategy and should be re-hashed.
// Returns (false, false) safely when v is nil.
func (v *Validator) Verify(password, passwordHash string) (ok, needsUpgrade bool) {
	if v == nil {
		return false, false
	}
	parseHash := v.parseHash
	if parseHash == nil {
		parseHash = parsePasswordHash
	}
	pwdh, err := parseHash(passwordHash)
	if err != nil {
		return false, false
	}
	return v.validatePassword(password, pwdh)
}

// NewValidator creates a new Validator instance targeting the default Argon2id strategy.
func NewValidator() *Validator {
	return newValidator(
		parsePasswordHash,
		createPasswordHashingStrategy,
		defaultStrategy)
}

// NewValidatorWithParams creates a Validator whose needsUpgrade target matches params.
func NewValidatorWithParams(params Argon2Params) (*Validator, error) {
	strategy, err := params.Strategy()
	if err != nil {
		return nil, err
	}
	return newValidator(
		parsePasswordHash,
		createPasswordHashingStrategy,
		strategy), nil
}
