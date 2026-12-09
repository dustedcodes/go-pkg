// Package passwd provides password hashing, verification, and password policy validation.
package passwd

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/dustedcodes/go-pkg/encoding/base62"
	"github.com/dustedcodes/go-pkg/security/compare"
	"github.com/dustedcodes/go-pkg/security/rng"
	"golang.org/x/crypto/argon2"
)

// saltFunc generates a new salt.
type saltFunc = func(int) ([]byte, error)

// hashFunc computes a hash of a given password and salt.
type hashFunc = func(password, salt []byte) ([]byte, error)

// hashFuncFactory creates a hashFunc from a given strategy.
type hashFuncFactory = func(strategy string) (hashFunc, error)

// parseHashFunc parses a password hash.
type parseHashFunc = func(passwordHash string) (*passwordHash, error)

// passwordHash is a parsed or freshly computed password hash.
type passwordHash struct {
	salt       []byte
	hash       []byte
	strategy   string
	base64Salt string
	base64Hash string
}

// String returns the storable "<strategy>.<base64 salt>.<base64 hash>" form of h.
func (h *passwordHash) String() string {
	return fmt.Sprintf(
		"%s.%s.%s",
		h.strategy,
		h.base64Salt,
		h.base64Hash)
}

// MaxPasswordBytes is the maximum password length in bytes accepted by Hash and Verify.
// It bounds the work done on untrusted input before any key derivation runs; 4096 bytes
// comfortably fits MaxLengthCheck(1024) used by DefaultPolicy, even for 4-byte runes.
const MaxPasswordBytes = 4096

const (
	// defaultStrategy is the current default hashing strategy: Argon2id with 64 MiB memory, 3 iterations, 2 threads, 32-byte key.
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

// supportedStrategies maps algorithm identifiers to their hashFuncFactory.
var supportedStrategies = map[string]hashFuncFactory{
	"argon2id": createArgon2idFunc,
	"pbkdf2":   createPBKDF2Func,
}

// createArgon2idFunc creates the Argon2id key derivation function from a strategy
// in the format "argon2id/<memoryKiB>/<time>/<threads>/<keyLen>".
func createArgon2idFunc(strategy string) (hashFunc, error) {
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

	return func(password, salt []byte) ([]byte, error) {
		return argon2.IDKey(password, salt, t, m, p, l), nil
	}, nil
}

// createPBKDF2Func creates the legacy PBKDF2 key stretching function from a strategy.
func createPBKDF2Func(strategy string) (hashFunc, error) {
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

	// pbkdf2.Key can fail (e.g. in FIPS 140-3 mode for short keys or salts),
	// so the error is returned to the caller instead of panicking.
	computeHash := func(password, salt []byte) ([]byte, error) {
		return pbkdf2.Key(sha256.New, string(password), salt, iterations, hashLength)
	}
	return computeHash, nil
}

// defaultHashFunc parses defaultStrategy once and caches the result, so NewHasher, zero-value
// Hashers, the package-level Hash, and verification of default-strategy hashes do not re-parse
// the strategy string on every call.
var defaultHashFunc = sync.OnceValues(func() (hashFunc, error) {
	return parseHashingStrategy(defaultStrategy)
})

// createPasswordHashingStrategy returns the hashing function for the given strategy.
func createPasswordHashingStrategy(strategy string) (hashFunc, error) {
	if strategy == defaultStrategy {
		return defaultHashFunc()
	}
	return parseHashingStrategy(strategy)
}

// parseHashingStrategy parses strategy into its hashing function.
func parseHashingStrategy(strategy string) (hashFunc, error) {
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

// parsePasswordHash parses a stored "<strategy>.<salt>.<hash>" string.
func parsePasswordHash(encoded string) (*passwordHash, error) {
	errInvalidPwdh := errors.New("invalid password hash format")

	// If the hash doesn't consist of 3 parts (strategy, salt, hash) then it's invalid.
	if encoded == "" {
		return nil, errInvalidPwdh
	}

	const expectedParts = 3
	actualParams := strings.Split(encoded, ".")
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

// Argon2Params configures the Argon2id cost parameters for password hashing.
type Argon2Params struct {
	// MemoryKiB is the memory cost in kibibytes (allowed range: 1 MiB to 1 GiB).
	MemoryKiB uint32
	// Time is the number of passes (iterations) over memory (allowed range: 1 to 64).
	Time uint32
	// Threads is the degree of parallelism (allowed range: 1 to 64).
	Threads uint8
	// KeyLen is the length of the derived hash in bytes (allowed range: 16 to 256).
	KeyLen uint32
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

// Validate reports an error wrapping ErrInvalidParams if any parameter is outside the safe
// Argon2id bounds.
func (p Argon2Params) Validate() error {
	if p.MemoryKiB < minArgon2MemKiB || p.MemoryKiB > maxArgon2MemKiB {
		return fmt.Errorf("%w: MemoryKiB must be in [%d, %d], got %d", ErrInvalidParams, minArgon2MemKiB, maxArgon2MemKiB, p.MemoryKiB)
	}
	if p.Time < minArgon2Time || p.Time > maxArgon2Time {
		return fmt.Errorf("%w: Time must be in [%d, %d], got %d", ErrInvalidParams, minArgon2Time, maxArgon2Time, p.Time)
	}
	if p.Threads < minArgon2Threads || p.Threads > maxArgon2Threads {
		return fmt.Errorf("%w: Threads must be in [%d, %d], got %d", ErrInvalidParams, minArgon2Threads, maxArgon2Threads, p.Threads)
	}
	if p.KeyLen < minArgon2KeyLen || p.KeyLen > maxHashLen {
		return fmt.Errorf("%w: KeyLen must be in [%d, %d], got %d", ErrInvalidParams, minArgon2KeyLen, maxHashLen, p.KeyLen)
	}
	return nil
}

// String formats p as the strategy prefix stored in password hashes,
// e.g. "argon2id/65536/3/2/32". It does not validate p; call Validate first.
func (p Argon2Params) String() string {
	return fmt.Sprintf("argon2id/%d/%d/%d/%d", p.MemoryKiB, p.Time, p.Threads, p.KeyLen)
}

var (
	// ErrEmptyPassword is returned by Hash / (*Hasher).Hash and Verify / (*Verifier).Verify
	// when the provided password is empty.
	ErrEmptyPassword = errors.New("passwd: password must not be empty")
	// ErrPasswordTooLong is returned by Hash / (*Hasher).Hash and Verify / (*Verifier).Verify
	// when the provided password exceeds MaxPasswordBytes.
	ErrPasswordTooLong = errors.New("passwd: password exceeds maximum length")
	// ErrUninitialized is returned when a nil *Hasher or *Verifier is used.
	ErrUninitialized = errors.New("passwd: nil Hasher or Verifier")
	// ErrInvalidParams is returned by Argon2Params.Validate, NewHasherWithParams, and
	// NewVerifierWithParams when a parameter is outside the safe Argon2id bounds.
	ErrInvalidParams = errors.New("passwd: invalid Argon2id parameters")
	// ErrHash is returned by Hash / (*Hasher).Hash and Verify / (*Verifier).Verify when
	// generating the random salt or deriving the key fails.
	ErrHash = errors.New("passwd: failed hashing password")
	// ErrMismatch is returned by Verify / (*Verifier).Verify when the password does not
	// match the stored hash.
	ErrMismatch = errors.New("passwd: password does not match")
	// ErrInvalidHash is returned by Verify / (*Verifier).Verify when the stored hash is
	// malformed or uses an unsupported or out-of-bounds strategy.
	ErrInvalidHash = errors.New("passwd: invalid password hash")
)

// Hash generates a salted password hash using the default Argon2id strategy.
// It returns ErrEmptyPassword if password is empty (since empty passwords are
// always rejected by Verify / (*Verifier).Verify).
func Hash(password string) (string, error) {
	return NewHasher().Hash(password)
}

// Verify checks password against passwordHash using the default verifier.
// It returns a nil error only if the password matches; see (*Verifier).Verify.
func Verify(password, passwordHash string) (needsUpgrade bool, err error) {
	return NewVerifier().Verify(password, passwordHash)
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
	computeHash hashFunc,
	strategy string,
) *Hasher {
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
	if len(password) > MaxPasswordBytes {
		return nil, ErrPasswordTooLong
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
			return nil, fmt.Errorf("%w: %w", ErrInvalidParams, err)
		}
	}

	salt, err := generateSalt(32)
	if err != nil {
		return nil, fmt.Errorf("%w (generating salt): %w", ErrHash, err)
	}
	hash, err := computeHash([]byte(password), salt)
	if err != nil {
		return nil, fmt.Errorf("%w (deriving key): %w", ErrHash, err)
	}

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
	hash, err := h.computePasswordHash(password)
	if err != nil {
		return "", err
	}
	return hash.String(), nil
}

// NewHasher creates a new Hasher instance using the default Argon2id hashing strategy.
func NewHasher() *Hasher {
	// defaultStrategy is a valid constant, so the cached hashFunc is always available; if it
	// were not, computePasswordHash would report the error on first use.
	computeHash, err := defaultHashFunc()
	if err != nil {
		computeHash = nil
	}
	return newHasher(rng.Bytes, computeHash, defaultStrategy)
}

// NewHasherWithParams creates a Hasher configured with validated Argon2id parameters.
func NewHasherWithParams(params Argon2Params) (*Hasher, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}
	strategy := params.String()
	computeHash, err := createPasswordHashingStrategy(strategy)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidParams, err)
	}
	return &Hasher{
		generateSalt: rng.Bytes,
		computeHash:  computeHash,
		strategy:     strategy,
	}, nil
}

// Verifier verifies plaintext passwords against stored password hashes.
// A zero-value Verifier uses the default parser and Argon2id target strategy.
type Verifier struct {
	parseHash          parseHashFunc
	computeHashFactory hashFuncFactory
	defaultStrategy    string
}

func newVerifier(
	parseHash parseHashFunc,
	computeHashFactory hashFuncFactory,
	defaultStrategy string,
) *Verifier {
	return &Verifier{
		parseHash:          parseHash,
		computeHashFactory: computeHashFactory,
		defaultStrategy:    defaultStrategy,
	}
}

func (v *Verifier) verifyPassword(password string, hash *passwordHash) (needsUpgrade bool, err error) {
	if v == nil {
		return false, ErrUninitialized
	}
	if password == "" {
		return false, ErrEmptyPassword
	}
	if len(password) > MaxPasswordBytes {
		return false, ErrPasswordTooLong
	}
	if hash == nil {
		return false, ErrInvalidHash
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
	computeHash, err := computeHashFactory(hash.strategy)
	if err != nil {
		return false, ErrInvalidHash
	}

	// Compute the actual hash.
	computedHash, err := computeHash([]byte(password), hash.salt)
	if err != nil {
		return false, fmt.Errorf("%w (deriving key): %w", ErrHash, err)
	}

	if !compare.NonEmptyBytes(hash.hash, computedHash) {
		return false, ErrMismatch
	}
	return hash.strategy != targetStrategy, nil
}

// Verify checks password against passwordHash. It returns a nil error only if the
// password matches, in which case needsUpgrade reports whether the stored hash uses an
// outdated strategy and should be re-hashed. Otherwise needsUpgrade is false and err
// wraps ErrMismatch, ErrInvalidHash, ErrEmptyPassword, ErrHash, or ErrUninitialized
// (when v is nil). Always treat a non-nil error as a failed login.
func (v *Verifier) Verify(password, passwordHash string) (needsUpgrade bool, err error) {
	if v == nil {
		return false, ErrUninitialized
	}
	if password == "" {
		return false, ErrEmptyPassword
	}
	parseHash := v.parseHash
	if parseHash == nil {
		parseHash = parsePasswordHash
	}
	hash, err := parseHash(passwordHash)
	if err != nil {
		return false, ErrInvalidHash
	}
	return v.verifyPassword(password, hash)
}

// NewVerifier creates a new Verifier instance targeting the default Argon2id strategy.
func NewVerifier() *Verifier {
	return newVerifier(
		parsePasswordHash,
		createPasswordHashingStrategy,
		defaultStrategy)
}

// NewVerifierWithParams creates a Verifier whose needsUpgrade target matches params.
func NewVerifierWithParams(params Argon2Params) (*Verifier, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}
	strategy := params.String()
	return newVerifier(
		parsePasswordHash,
		createPasswordHashingStrategy,
		strategy), nil
}
