package passwd

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/dustedcodes/go-pkg/testing/assert"
)

func Test_createPasswordHashingStrategy_WithUnknownStrategy_ReturnsError(t *testing.T) {
	fn, err := createPasswordHashingStrategy("unknown")
	if fn != nil {
		t.Error("createPasswordHashingStrategy should not have instantiated a hashing function.")
	}
	if err == nil {
		t.Error("createPasswordHashingStrategy was expected to return an error.")
	}
}

func Test_createPasswordHashingStrategy_WithKnownStrategy_ReturnsHashFunc(t *testing.T) {
	for _, s := range []string{"argon2id/1024/1/1/16", defaultStrategy} {
		fn, err := createPasswordHashingStrategy(s)
		if fn == nil {
			t.Errorf("expected hash function for strategy %q", s)
		}
		if err != nil {
			t.Errorf("unexpected error for strategy %q: %v", s, err)
		}
	}
}

func Test_createPasswordHashingStrategy_RejectsInvalidBounds(t *testing.T) {
	bad := []string{
		"",
		"pbkdf2/hmacsha256/1S/RS", // legacy PBKDF2 no longer supported
		"argon2id/65536/3/2",      // missing keyLen
		"argon2id/100/3/2/32",     // memory too low
		"argon2id/2000000/3/2/32", // memory too high
		"argon2id/65536/0/2/32",   // time too low
		"argon2id/65536/65/2/32",  // time too high
		"argon2id/65536/3/0/32",   // threads too low
		"argon2id/65536/3/65/32",  // threads too high
		"argon2id/65536/3/2/8",    // keyLen too small
		"argon2id/65536/3/2/512",  // keyLen too large
	}
	for _, s := range bad {
		if _, err := createPasswordHashingStrategy(s); err == nil {
			t.Errorf("expected error for invalid strategy %q", s)
		}
	}
}

func Test_parsePasswordHash_ParsesStringCorrectly(t *testing.T) {
	strategy, salt, hash := "blah", []byte{1, 3, 5}, []byte{9, 5, 0}
	str := fmt.Sprintf(
		"%v.%v.%v",
		strategy,
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(hash))

	pwdHash, err := parsePasswordHash(str)
	if err != nil {
		t.Fatalf("parsePasswordHash returned an unexpected error: %v", err)
	}
	assert.Equal(t, strategy, pwdHash.strategy)

	if !bytes.Equal(salt, pwdHash.salt) {
		t.Errorf("Expected: %x, Actual: %x", salt, pwdHash.salt)
	}

	if !bytes.Equal(hash, pwdHash.hash) {
		t.Errorf("Expected: %x, Actual: %x", hash, pwdHash.hash)
	}

	// Ensure parse error does not leak the raw input hash string.
	secretInput := "super-secret-invalid-hash"
	_, err = parsePasswordHash(secretInput)
	if err == nil || strings.Contains(err.Error(), secretInput) {
		t.Errorf("parsePasswordHash error should not leak raw input: %v", err)
	}
}

func Test_DefaultArgon2id_RoundTrip(t *testing.T) {
	hasher := NewHasher()
	verifier := NewVerifier()

	stored, err := hasher.Hash("CorrectHorseBatteryStaple!99")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}
	if !strings.HasPrefix(stored, "argon2id/") {
		t.Fatalf("expected argon2id default strategy, got %q", stored)
	}

	needsUpgrade, err := verifier.Verify("CorrectHorseBatteryStaple!99", stored)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	assert.Equal(t, false, needsUpgrade)

	needsUpgrade, err = verifier.Verify("wrong-password", stored)
	if !errors.Is(err, ErrMismatch) {
		t.Errorf("Verify wrong password err = %v, want ErrMismatch", err)
	}
	assert.Equal(t, false, needsUpgrade)
}

func Test_ValidatePassword_WithLegacyPBKDF2_ReturnsInvalidHash(t *testing.T) {
	password := "Just4Now!2019"
	pwdHash := "pbkdf2/hmacsha256/12/G8.dg5ahoV589/FfUTOh1BmO6CJRWl5yY/HkPpjLC7KRyM=.jLyCcDQoSCRAZGQ6epILRXydRYeg6kT+6GsGTuJQe9+iqkxl9cnLrMPtBig4ZuwmEhjP/uye0s0YIw6sS/xcJg=="

	verifier := NewVerifier()
	requiresUpgrade, err := verifier.Verify(password, pwdHash)
	assert.ErrorIs(t, err, ErrInvalidHash)
	assert.Equal(t, false, requiresUpgrade)
}

func Test_ValidatePassword_WithWrongPassword_ReturnsErrMismatch(t *testing.T) {
	fastHasher, err := NewHasherWithParams(Argon2Params{MemoryKiB: 1024, Time: 1, Threads: 1, KeyLen: 32})
	assert.NoError(t, err)
	pwdHash, err := fastHasher.Hash("Just4Now!2019")
	assert.NoError(t, err)

	verifier := NewVerifier()
	requiresUpgrade, err := verifier.Verify("wrong-PassWord", pwdHash)
	assert.ErrorIs(t, err, ErrMismatch)
	assert.Equal(t, false, requiresUpgrade)
}

func Test_ValidatePassword_WithCorrectPasswordAndOutdatedParams_RequestsUpgrade(t *testing.T) {
	password := "Just4Now!2019"
	oldHasher, err := NewHasherWithParams(Argon2Params{MemoryKiB: 1024, Time: 1, Threads: 1, KeyLen: 32})
	assert.NoError(t, err)
	pwdHash, err := oldHasher.Hash(password)
	assert.NoError(t, err)

	verifier := NewVerifier()
	requiresUpgrade, err := verifier.Verify(password, pwdHash)
	assert.NoError(t, err)
	assert.Equal(t, true, requiresUpgrade)
}

func Test_ZeroValueNilReceiverAndHashVerifyHelpers(t *testing.T) {
	if _, err := Hash(""); !errors.Is(err, ErrEmptyPassword) {
		t.Fatalf("Hash empty err = %v, want ErrEmptyPassword", err)
	}
	var nilHasher *Hasher
	if _, err := nilHasher.Hash("secret"); !errors.Is(err, ErrUninitialized) {
		t.Fatalf("nil Hasher.Hash err = %v, want ErrUninitialized", err)
	}
	var nilVerifier *Verifier
	if up, err := nilVerifier.Verify("secret", "hash"); up || !errors.Is(err, ErrUninitialized) {
		t.Fatalf("nil Verifier.Verify = (%v, %v), want (false, ErrUninitialized)", up, err)
	}

	h, err := Hash("CorrectHorseBatteryStaple!")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}
	needsUpgrade, err := Verify("CorrectHorseBatteryStaple!", h)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	assert.Equal(t, false, needsUpgrade)

	// Zero-value Hasher and Verifier must work without panicking.
	var zh Hasher
	var zv Verifier
	h2, err := zh.Hash("ZeroValuePass!1")
	if err != nil {
		t.Fatalf("zero Hasher.Hash failed: %v", err)
	}
	upgrade2, err := zv.Verify("ZeroValuePass!1", h2)
	if err != nil {
		t.Fatalf("zero Verifier.Verify failed: %v", err)
	}
	assert.Equal(t, false, upgrade2)
}

func Test_StrictBase64EmptySaltAndCustomArgon2Params(t *testing.T) {
	// Empty salt, empty hash, CR/LF injection, and non-canonical padding must be rejected.
	for _, bad := range []string{
		"argon2id/65536/3/2/32..YWJj",
		"argon2id/65536/3/2/32.YWJj.",
		"argon2id/65536/3/2/32.AB==.YWJj",
		"argon2id/65536/3/2/32.YW\nJj.YWJj",
		"argon2id/65536/3/2/32.YWJj.YW\r\nJj",
	} {
		if _, err := parsePasswordHash(bad); err == nil {
			t.Errorf("expected parsePasswordHash error for %q", bad)
		}
	}

	// Invalid Argon2Params rejected.
	if _, err := NewHasherWithParams(Argon2Params{MemoryKiB: 1, Time: 1, Threads: 1, KeyLen: 32}); err == nil {
		t.Error("expected error for out-of-bounds MemoryKiB")
	}
	if _, err := NewVerifierWithParams(Argon2Params{MemoryKiB: 1024, Time: 0, Threads: 1, KeyLen: 32}); err == nil {
		t.Error("expected error for out-of-bounds Time")
	}

	// Custom fast Argon2id parameters round-trip and trigger needsUpgrade on default verifier.
	fastParams := Argon2Params{MemoryKiB: 4096, Time: 1, Threads: 1, KeyLen: 32}
	fastHasher, err := NewHasherWithParams(fastParams)
	if err != nil {
		t.Fatalf("NewHasherWithParams failed: %v", err)
	}
	fastVerifier, err := NewVerifierWithParams(fastParams)
	if err != nil {
		t.Fatalf("NewVerifierWithParams failed: %v", err)
	}

	stored, err := fastHasher.Hash("CustomParams!1")
	if err != nil {
		t.Fatalf("fastHasher.Hash failed: %v", err)
	}
	needsUpgrade, err := fastVerifier.Verify("CustomParams!1", stored)
	if err != nil {
		t.Fatalf("fastVerifier.Verify failed: %v", err)
	}
	assert.Equal(t, false, needsUpgrade)

	// Default validator sees fastParams as outdated -> needsUpgrade=true.
	upgradeDef, err := Verify("CustomParams!1", stored)
	if err != nil {
		t.Fatalf("Verify failed: %v", err)
	}
	assert.Equal(t, true, upgradeDef)
}

func Test_HasherAndVerifier_Concurrent(t *testing.T) {
	params := Argon2Params{MemoryKiB: 1024, Time: 1, Threads: 1, KeyLen: 32}
	h, err := NewHasherWithParams(params)
	if err != nil {
		t.Fatalf("NewHasherWithParams: %v", err)
	}
	v, err := NewVerifierWithParams(params)
	if err != nil {
		t.Fatalf("NewVerifierWithParams: %v", err)
	}
	stored, err := h.Hash("concurrent-secret")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, hashErr := h.Hash("concurrent-secret"); hashErr != nil {
				t.Errorf("concurrent Hash failed: %v", hashErr)
			}
			if up, verErr := v.Verify("concurrent-secret", stored); verErr != nil || up {
				t.Errorf("concurrent Verify = (%v, %v), want (false, nil)", up, verErr)
			}
		})
	}
	wg.Wait()
}

func FuzzVerify(f *testing.F) {
	fastHasher, _ := NewHasherWithParams(Argon2Params{MemoryKiB: 1024, Time: 1, Threads: 1, KeyLen: 32})
	validArgon, _ := fastHasher.Hash("seed-password")
	f.Add("seed-password", validArgon)
	f.Add("seed-password", "pbkdf2/sha256/100/32.YWJjZGVmZ2hpamtsbW5vcA.YWJjZGVmZ2hpamtsbW5vcA")
	f.Add("seed-password", "")
	f.Add("", validArgon)
	f.Add("seed-password", "argon2id/9999999/3/2/32.YWJj.YWJj")
	f.Add("seed-password", "argon2id/1024/1/1/32..YWJj")
	f.Add("seed-password", "unknown/1/2/3.YWJj.YWJj")

	v := NewVerifier()
	f.Fuzz(func(t *testing.T, password, stored string) {
		parsed, err := parsePasswordHash(stored)
		if err != nil {
			if password != "" {
				if up, verErr := v.Verify(password, stored); up || !errors.Is(verErr, ErrInvalidHash) {
					t.Fatalf("Verify(%q, malformed) = (%v, %v), want (false, ErrInvalidHash)", password, up, verErr)
				}
			}
			return
		}
		// Avoid DoS-sized valid Argon2 parameters during rapid fuzzing while still testing strategy parsing.
		if _, stratErr := createPasswordHashingStrategy(parsed.strategy); stratErr != nil {
			if password != "" {
				if up, verErr := v.Verify(password, stored); up || !errors.Is(verErr, ErrInvalidHash) {
					t.Fatalf("Verify(%q, bad strategy) = (%v, %v), want (false, ErrInvalidHash)", password, up, verErr)
				}
			}
			return
		}
		if strings.HasPrefix(parsed.strategy, "argon2id/1024/1/1/") {
			_, _ = v.Verify(password, stored)
		}
	})
}

func Test_PasswordLengthCap(t *testing.T) {
	// Cheap parameters keep the boundary test fast; the cap is independent of the strategy.
	h, err := NewHasherWithParams(Argon2Params{MemoryKiB: 1024, Time: 1, Threads: 1, KeyLen: 16})
	assert.NoError(t, err)

	atLimit := strings.Repeat("a", MaxPasswordBytes)
	stored, err := h.Hash(atLimit)
	assert.NoError(t, err)
	_, err = NewVerifier().Verify(atLimit, stored)
	assert.NoError(t, err)

	tooLong := atLimit + "a"
	_, err = h.Hash(tooLong)
	assert.ErrorIs(t, err, ErrPasswordTooLong)
	_, err = Hash(tooLong)
	assert.ErrorIs(t, err, ErrPasswordTooLong)
	needsUpgrade, err := NewVerifier().Verify(tooLong, stored)
	assert.ErrorIs(t, err, ErrPasswordTooLong)
	assert.False(t, needsUpgrade)

	// Every password accepted by DefaultPolicy must also be accepted by Hash.
	maxRunes := strings.Repeat("€", MaxPasswordBytes/4-4) + "Aa1!"
	assert.NoError(t, DefaultPolicy()(maxRunes))
	assert.True(t, len(maxRunes) <= MaxPasswordBytes)
	assert.ErrorIs(t, DefaultPolicy()(maxRunes+"x"), ErrTooLong)
}

func Test_DefaultStrategyIsParsedOnce(t *testing.T) {
	if NewHasher().computeHash == nil {
		t.Fatal("NewHasher() should carry the cached default hash function")
	}
	first, err := createPasswordHashingStrategy(defaultStrategy)
	assert.NoError(t, err)
	second, err := createPasswordHashingStrategy(defaultStrategy)
	assert.NoError(t, err)
	if fmt.Sprintf("%p", first) != fmt.Sprintf("%p", second) {
		t.Error("default strategy hash function should be cached and reused")
	}
}
