package token

import (
	"bytes"
	"errors"
	"testing"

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
