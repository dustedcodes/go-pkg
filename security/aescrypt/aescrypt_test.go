package aescrypt

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

func Test_EncryptAndDecryptGCM(t *testing.T) {
	for _, keyLen := range []int{16, 24, 32} {
		key := bytes.Repeat([]byte{0x11}, keyLen)
		plain := []byte("authenticated secret payload")
		aad := []byte("context-v1")

		ciphertext, err := EncryptGCM(key, plain, aad)
		if err != nil {
			t.Fatalf("EncryptGCM (keyLen=%d) failed: %v", keyLen, err)
		}

		got, err := DecryptGCM(key, ciphertext, aad)
		if err != nil {
			t.Fatalf("DecryptGCM (keyLen=%d) failed: %v", keyLen, err)
		}
		if !bytes.Equal(got, plain) {
			t.Fatalf("got %q, want %q", got, plain)
		}

		// Empty plaintext and nil AAD round-trip cleanly.
		emptyCT, err := EncryptGCM(key, nil, nil)
		if err != nil {
			t.Fatalf("EncryptGCM empty (keyLen=%d) failed: %v", keyLen, err)
		}
		emptyPT, err := DecryptGCM(key, emptyCT, nil)
		if err != nil {
			t.Fatalf("DecryptGCM empty (keyLen=%d) failed: %v", keyLen, err)
		}
		if len(emptyPT) != 0 {
			t.Fatalf("got %q, want empty plaintext", emptyPT)
		}

		// Wrong AAD must fail authentication.
		if _, err := DecryptGCM(key, ciphertext, []byte("wrong-aad")); !errors.Is(err, ErrDecryptionFailed) {
			t.Fatalf("DecryptGCM wrong AAD err = %v, want ErrDecryptionFailed", err)
		}

		// Tampered ciphertext must fail authentication.
		tampered := bytes.Clone(ciphertext)
		tampered[len(tampered)-1] ^= 0xff
		if _, err := DecryptGCM(key, tampered, aad); !errors.Is(err, ErrDecryptionFailed) {
			t.Fatalf("DecryptGCM tampered err = %v, want ErrDecryptionFailed", err)
		}

		// Short ciphertext must return ErrCiphertextTooShort without panicking.
		if _, err := DecryptGCM(key, []byte("short"), aad); !errors.Is(err, ErrCiphertextTooShort) {
			t.Fatalf("DecryptGCM short err = %v, want ErrCiphertextTooShort", err)
		}
	}
}

func FuzzDecryptGCM(f *testing.F) {
	key := bytes.Repeat([]byte{0x24}, 32)
	valid, _ := EncryptGCM(key, []byte("seed plaintext"), []byte("aad"))
	f.Add(valid, []byte("aad"))
	f.Add([]byte{}, []byte{})
	f.Add([]byte("short"), []byte("aad"))

	f.Fuzz(func(_ *testing.T, ciphertext, aad []byte) {
		_, _ = DecryptGCM(key, ciphertext, aad)
	})
}

func Test_NewGCM_AndSentinels(t *testing.T) {
	if _, err := NewGCM([]byte("short")); err == nil {
		t.Fatal("expected invalid key length error")
	}
	key := bytes.Repeat([]byte{0x77}, 32)
	g, err := NewGCM(key)
	if err != nil {
		t.Fatalf("NewGCM failed: %v", err)
	}
	ct, err := g.Encrypt([]byte("hello"), []byte("aad"))
	if err != nil {
		t.Fatalf("GCM.Encrypt failed: %v", err)
	}
	pt, err := g.Decrypt(ct, []byte("aad"))
	if err != nil || string(pt) != "hello" {
		t.Fatalf("GCM.Decrypt = (%q, %v)", pt, err)
	}
	var zero GCM
	if _, err := zero.Encrypt([]byte("a"), nil); !errors.Is(err, ErrUninitialized) {
		t.Errorf("zero GCM.Encrypt err = %v, want ErrUninitialized", err)
	}
	if _, err := zero.Decrypt(ct, nil); !errors.Is(err, ErrUninitialized) {
		t.Errorf("zero GCM.Decrypt err = %v, want ErrUninitialized", err)
	}
}

func Test_GCM_Concurrent(t *testing.T) {
	key := bytes.Repeat([]byte{0x88}, 32)
	g, err := NewGCM(key)
	if err != nil {
		t.Fatalf("NewGCM: %v", err)
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 10 {
				ct, encErr := g.Encrypt([]byte("payload"), []byte("aad"))
				if encErr != nil {
					t.Errorf("Encrypt: %v", encErr)
					return
				}
				pt, decErr := g.Decrypt(ct, []byte("aad"))
				if decErr != nil || string(pt) != "payload" {
					t.Errorf("Decrypt = (%q, %v)", pt, decErr)
				}
			}
		})
	}
	wg.Wait()
}
