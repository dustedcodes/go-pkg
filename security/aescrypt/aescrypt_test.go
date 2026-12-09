package aescrypt

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

func Test_EncryptAndDecrypt_ReturnsInitialMessage(t *testing.T) {
	key := []byte{
		96, 245, 15, 133, 99, 15, 153,
		159, 49, 74, 43, 238, 216, 14,
		67, 167, 96, 245, 15, 133, 99,
		15, 153, 159, 49, 74, 43, 238,
		216, 14, 67, 167,
	}
	plain := []byte{255, 166, 255, 18, 245, 164, 155, 234, 219, 108, 114, 42, 90}

	ciphertext, err := EncryptCBC(key, plain)
	if err != nil {
		t.Fatalf("Error when encrypting message: %v", err)
	}

	plain2, err := DecryptCBC(key, ciphertext)
	if err != nil {
		t.Fatalf("Error when decrypting message: %v", err)
	}

	if !bytes.Equal(plain, plain2) {
		t.Errorf("Expected: %x, Actual: %x", plain, plain2)
	}
}

func Test_Decrypt_WithEncryptedMessageFromDotnet_ReturnsCorrectPlainMessage(t *testing.T) {
	key := []byte{
		96, 245, 15, 133, 99, 15, 153, 159,
		49, 74, 43, 238, 216, 14, 67, 167,
		96, 245, 15, 133, 99, 15, 153, 159,
		49, 74, 43, 238, 216, 14, 67, 167,
	}
	ciphertext := []byte{
		247, 221, 84, 208, 24, 176, 34, 8,
		204, 97, 104, 105, 135, 59, 176, 47,
		198, 159, 180, 111, 229, 139, 35, 0,
		18, 11, 70, 154, 6, 140, 62, 17, 8,
		198, 71, 238, 10, 196, 59, 198, 0, 75,
		219, 223, 197, 145, 88, 40, 181, 196,
		25, 22, 8, 132, 180, 127, 73, 31, 21,
		188, 55, 97, 168, 197,
	}
	expected := "The world is flat, but don't tell anyone."

	plain, err := DecryptCBC(key, ciphertext)
	if err != nil {
		t.Fatalf("Error when decrypting message: %v", err)
	}

	if expected != string(plain) {
		t.Errorf("Expected: %q, Actual: %q", expected, string(plain))
	}
}

func Test_Decrypt_MalformedCiphertextDoesNotPanic(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	for _, bad := range [][]byte{{}, make([]byte, 5), make([]byte, 16), make([]byte, 33)} {
		if _, err := DecryptCBC(key, bad); err == nil {
			t.Errorf("expected error for ciphertext len=%d", len(bad))
		}
	}
}

func Test_EncryptAndDecryptGCM(t *testing.T) {
	key := bytes.Repeat([]byte{0x11}, 32)
	plain := []byte("authenticated secret payload")
	aad := []byte("context-v1")

	ciphertext, err := EncryptGCM(key, plain, aad)
	if err != nil {
		t.Fatalf("EncryptGCM failed: %v", err)
	}

	got, err := DecryptGCM(key, ciphertext, aad)
	if err != nil {
		t.Fatalf("DecryptGCM failed: %v", err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("got %q, want %q", got, plain)
	}

	// Wrong AAD must fail authentication.
	if _, err := DecryptGCM(key, ciphertext, []byte("wrong-aad")); err == nil {
		t.Fatal("expected DecryptGCM to fail with wrong AAD")
	}

	// Tampered ciphertext must fail authentication.
	tampered := bytes.Clone(ciphertext)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := DecryptGCM(key, tampered, aad); err == nil {
		t.Fatal("expected DecryptGCM to fail on tampered ciphertext")
	}

	// Short ciphertext must return an error without panicking.
	if _, err := DecryptGCM(key, []byte("short"), aad); err == nil {
		t.Fatal("expected DecryptGCM to fail on short ciphertext")
	}
}

func FuzzDecryptCBC(f *testing.F) {
	key := bytes.Repeat([]byte{0x42}, 32)
	valid, _ := EncryptCBC(key, []byte("seed plaintext"))
	f.Add(valid)
	f.Add([]byte{})
	f.Add(make([]byte, 16))
	f.Add(make([]byte, 32))

	f.Fuzz(func(_ *testing.T, ciphertext []byte) {
		_, _ = DecryptCBC(key, ciphertext)
	})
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
