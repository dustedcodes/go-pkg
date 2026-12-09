package aescrypt

import (
	"bytes"
	"errors"
	"testing"
)

func TestGCMSentinelErrors(t *testing.T) {
	// Invalid key lengths wrap ErrInvalidKeyLength across constructors and one-shot helpers.
	for _, badKey := range [][]byte{nil, {}, make([]byte, 15), make([]byte, 17), make([]byte, 31), make([]byte, 33)} {
		if _, err := NewGCM(badKey); !errors.Is(err, ErrInvalidKeyLength) {
			t.Errorf("NewGCM(len=%d) error = %v, want ErrInvalidKeyLength", len(badKey), err)
		}
		if _, err := EncryptGCM(badKey, []byte("msg"), nil); !errors.Is(err, ErrInvalidKeyLength) {
			t.Errorf("EncryptGCM(len=%d) error = %v, want ErrInvalidKeyLength", len(badKey), err)
		}
		if _, err := DecryptGCM(badKey, make([]byte, 40), nil); !errors.Is(err, ErrInvalidKeyLength) {
			t.Errorf("DecryptGCM(len=%d) error = %v, want ErrInvalidKeyLength", len(badKey), err)
		}
	}

	// Nil and zero-value *GCM receivers return ErrUninitialized without panicking.
	var nilGCM *GCM
	if _, err := nilGCM.Encrypt([]byte("a"), nil); !errors.Is(err, ErrUninitialized) {
		t.Errorf("nil GCM.Encrypt() error = %v, want ErrUninitialized", err)
	}
	if _, err := nilGCM.Decrypt(make([]byte, 40), nil); !errors.Is(err, ErrUninitialized) {
		t.Errorf("nil GCM.Decrypt() error = %v, want ErrUninitialized", err)
	}

	// Short ciphertexts return ErrCiphertextTooShort.
	key := bytes.Repeat([]byte{1}, 32)
	g, err := NewGCM(key)
	if err != nil {
		t.Fatalf("NewGCM() unexpected error: %v", err)
	}
	for _, short := range [][]byte{nil, {}, make([]byte, 12), make([]byte, 27)} {
		if _, decErr := g.Decrypt(short, nil); !errors.Is(decErr, ErrCiphertextTooShort) {
			t.Errorf("Decrypt(len=%d) error = %v, want ErrCiphertextTooShort", len(short), decErr)
		}
	}

	// Tampered or wrong-key ciphertext wraps ErrDecryptionFailed.
	ct, err := g.Encrypt([]byte("secret"), []byte("aad"))
	if err != nil {
		t.Fatalf("Encrypt() unexpected error: %v", err)
	}
	other, err := NewGCM(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatalf("NewGCM() unexpected error: %v", err)
	}
	if _, decErr := other.Decrypt(ct, []byte("aad")); !errors.Is(decErr, ErrDecryptionFailed) {
		t.Errorf("Decrypt(wrong key) error = %v, want ErrDecryptionFailed", decErr)
	}
}
