package token

import (
	"bytes"
	"errors"
	"testing"

	"github.com/dustedcodes/go-pkg/security/aescrypt"
	"github.com/dustedcodes/go-pkg/security/sig"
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
	good := map[string][]byte{"k1": key}
	legacy := LegacyKeys{EncryptionKey: key, SigningKey: []byte("sign")}

	tests := []struct {
		name   string
		keys   map[string][]byte
		legacy []LegacyKeys
		want   []error
	}{
		{"no keys", nil, nil, []error{ErrNoKeys}},
		{"invalid key ID", map[string][]byte{"bad.id": key}, nil, []error{ErrInvalidKeyID}},
		{"invalid key", map[string][]byte{"k1": []byte("short")}, nil, []error{ErrInvalidKey, aescrypt.ErrInvalidKeyLength}},
		{"two legacy configs", good, []LegacyKeys{legacy, legacy}, []error{ErrInvalidLegacyKeys}},
		{"bad legacy encryption key", good, []LegacyKeys{{EncryptionKey: []byte("short"), SigningKey: []byte("s")}}, []error{ErrInvalidLegacyKeys}},
		{"empty legacy signing key", good, []LegacyKeys{{EncryptionKey: key}}, []error{ErrInvalidLegacyKeys, sig.ErrEmptyKey}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewValidator(tt.keys, tt.legacy...)
			for _, want := range tt.want {
				if !errors.Is(err, want) {
					t.Errorf("NewValidator() error = %v, want %v", err, want)
				}
			}
		})
	}
}
