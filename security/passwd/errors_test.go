package passwd

import (
	"errors"
	"strings"
	"testing"
)

var errSaltFailed = errors.New("salt failed")

func TestInvalidParamsWrapErrInvalidParams(t *testing.T) {
	bad := []Argon2Params{
		{MemoryKiB: 1, Time: 3, Threads: 2, KeyLen: 32},
		{MemoryKiB: 65536, Time: 0, Threads: 2, KeyLen: 32},
		{MemoryKiB: 65536, Time: 3, Threads: 0, KeyLen: 32},
		{MemoryKiB: 65536, Time: 3, Threads: 2, KeyLen: 1},
	}
	for _, p := range bad {
		if err := p.Validate(); !errors.Is(err, ErrInvalidParams) {
			t.Errorf("Validate(%+v) error = %v, want ErrInvalidParams", p, err)
		}
		if _, err := NewHasherWithParams(p); !errors.Is(err, ErrInvalidParams) {
			t.Errorf("NewHasherWithParams(%+v) error = %v, want ErrInvalidParams", p, err)
		}
		if _, err := NewVerifierWithParams(p); !errors.Is(err, ErrInvalidParams) {
			t.Errorf("NewVerifierWithParams(%+v) error = %v, want ErrInvalidParams", p, err)
		}
	}
}

func TestHashSaltFailureWrapsErrHash(t *testing.T) {
	h := &Hasher{generateSalt: func(int) ([]byte, error) { return nil, errSaltFailed }}
	_, err := h.Hash("Correct-Horse-1!")
	if !errors.Is(err, ErrHash) || !errors.Is(err, errSaltFailed) {
		t.Errorf("Hash() error = %v, want ErrHash wrapping the salt error", err)
	}
}

var errKeyFailed = errors.New("key derivation failed")

func TestHashKeyDerivationFailureWrapsErrHash(t *testing.T) {
	failing := func([]byte, []byte) ([]byte, error) { return nil, errKeyFailed }
	h := newHasher(func(int) ([]byte, error) { return []byte("salt"), nil }, failing, defaultStrategy)
	if _, err := h.Hash("Correct-Horse-1!"); !errors.Is(err, ErrHash) || !errors.Is(err, errKeyFailed) {
		t.Errorf("Hash() error = %v, want ErrHash wrapping the key error", err)
	}

	stored, err := Hash("Correct-Horse-1!")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}
	v := newVerifier(parsePasswordHash, func(string) (hashFunc, error) { return failing, nil }, defaultStrategy)
	up, err := v.Verify("Correct-Horse-1!", stored)
	if up || !errors.Is(err, ErrHash) || !errors.Is(err, errKeyFailed) {
		t.Errorf("Verify() = (%v, %v), want (false, ErrHash wrapping the key error)", up, err)
	}
}

func TestVerifyErrorSentinels(t *testing.T) {
	stored, err := Hash("Correct-Horse-1!")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}
	cases := []struct {
		name, password, hash string
		want                 error
	}{
		{"mismatch", "wrong", stored, ErrMismatch},
		{"empty password", "", stored, ErrEmptyPassword},
		{"empty password with malformed hash", "", "not-a-hash", ErrEmptyPassword},
		{"malformed hash", "Correct-Horse-1!", "not-a-hash", ErrInvalidHash},
		{"empty hash", "Correct-Horse-1!", "", ErrInvalidHash},
		{"unsupported strategy", "Correct-Horse-1!", "md5/1.YWJj.YWJj", ErrInvalidHash},
		{"removed pbkdf2 strategy", "Correct-Horse-1!", "pbkdf2/hmacsha256/1S/RS.YWJj.YWJj", ErrInvalidHash},
		{"out-of-bounds strategy", "Correct-Horse-1!", "argon2id/9999999/3/2/32.YWJj.YWJj", ErrInvalidHash},
	}
	for _, tc := range cases {
		up, err := Verify(tc.password, tc.hash)
		if up || !errors.Is(err, tc.want) {
			t.Errorf("%s: Verify = (%v, %v), want (false, %v)", tc.name, up, err, tc.want)
		}
		if tc.hash != "" && err != nil && strings.Contains(err.Error(), tc.hash) {
			t.Errorf("%s: error leaks the stored hash: %v", tc.name, err)
		}
	}
}
