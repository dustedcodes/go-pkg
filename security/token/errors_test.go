package token

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dustedcodes/go-pkg/security/aescrypt"
)

func TestNewGeneratorSentinelErrors(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	for _, kid := range []string{"", "has.dot", "spa ce"} {
		if _, err := NewGenerator(kid, key); !errors.Is(err, ErrInvalidKeyID) {
			t.Errorf("NewGenerator(%q) error = %v, want ErrInvalidKeyID", kid, err)
		}
	}
	_, err := NewGenerator("k1", []byte("short"))
	if !errors.Is(err, ErrInvalidKey) || !errors.Is(err, aescrypt.ErrInvalidKeyLength) {
		t.Errorf("NewGenerator(short key) error = %v, want ErrInvalidKey wrapping aescrypt.ErrInvalidKeyLength", err)
	}
}

func TestNewValidatorSentinelErrors(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)

	tests := []struct {
		name string
		keys map[string][]byte
		want []error
	}{
		{"no keys", nil, []error{ErrNoKeys}},
		{"invalid key ID", map[string][]byte{"bad.id": key}, []error{ErrInvalidKeyID}},
		{"invalid key", map[string][]byte{"k1": []byte("short")}, []error{ErrInvalidKey, aescrypt.ErrInvalidKeyLength}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewValidator(tt.keys)
			for _, want := range tt.want {
				if !errors.Is(err, want) {
					t.Errorf("NewValidator() error = %v, want %v", err, want)
				}
			}
		})
	}
}

func TestMaxLength(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	gen, err := NewGenerator("k1", key)
	if err != nil {
		t.Fatal(err)
	}
	val, err := NewValidator(map[string][]byte{"k1": key})
	if err != nil {
		t.Fatal(err)
	}

	// Grow the payload until Generate refuses it: every accepted token must fit MaxLength
	// and validate, and the first refusal must be ErrTooLong.
	refused := false
	for size := 2000; size <= MaxLength; size++ {
		data := bytes.Repeat([]byte{'x'}, size)
		tok, genErr := gen.Generate("kind", data, time.Hour)
		if genErr != nil {
			if !errors.Is(genErr, ErrTooLong) {
				t.Fatalf("Generate(%d bytes) error = %v, want ErrTooLong", size, genErr)
			}
			refused = true
			break
		}
		if len(tok) > MaxLength {
			t.Fatalf("Generate(%d bytes) produced %d-byte token, max %d", size, len(tok), MaxLength)
		}
		if _, valErr := val.Validate("kind", tok); valErr != nil {
			t.Fatalf("Validate(%d-byte token) error = %v", len(tok), valErr)
		}
	}
	if !refused {
		t.Fatal("Generate never returned ErrTooLong")
	}

	_, err = val.Validate("kind", tokenVersion+".k1."+strings.Repeat("A", MaxLength))
	if !errors.Is(err, ErrInvalid) || !errors.Is(err, ErrTooLong) {
		t.Errorf("Validate(oversized) error = %v, want ErrInvalid wrapping ErrTooLong", err)
	}
}
