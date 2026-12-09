package passwd

import (
	"errors"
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
