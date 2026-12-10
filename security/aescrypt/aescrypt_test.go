package aescrypt

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
)

// overhead is the 12-byte nonce plus the 16-byte GCM tag.
const overhead = 28

// mustGCM returns a GCM for a 32-byte key filled with b.
func mustGCM(t *testing.T, b byte) *GCM {
	t.Helper()
	g, err := NewGCM(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		t.Fatalf("NewGCM failed: %v", err)
	}
	return g
}

func TestRoundTrip(t *testing.T) {
	for _, keyLen := range []int{16, 24, 32} {
		for _, tc := range []struct {
			name       string
			plain, aad []byte
		}{
			{"with aad", []byte("authenticated secret payload"), []byte("context-v1")},
			{"nil aad", []byte("payload"), nil},
			{"empty plaintext", nil, nil},
			{"large", bytes.Repeat([]byte{0xab}, 1<<16), []byte("aad")},
		} {
			t.Run(fmt.Sprintf("AES-%d/%s", keyLen*8, tc.name), func(t *testing.T) {
				key := bytes.Repeat([]byte{0x11}, keyLen)
				ct, err := EncryptGCM(key, tc.plain, tc.aad)
				if err != nil {
					t.Fatalf("EncryptGCM failed: %v", err)
				}
				if len(ct) != len(tc.plain)+overhead {
					t.Fatalf("len(ciphertext) = %d, want %d", len(ct), len(tc.plain)+overhead)
				}
				got, err := DecryptGCM(key, ct, tc.aad)
				if err != nil {
					t.Fatalf("DecryptGCM failed: %v", err)
				}
				if !bytes.Equal(got, tc.plain) {
					t.Fatalf("round trip = %x, want %x", got, tc.plain)
				}
			})
		}
	}
}

// TestWireFormatCompatibility pins the nonce || ciphertext || tag layout: a ciphertext
// built manually with a fixed nonce via crypto/cipher.NewGCM must decrypt, so data
// encrypted by earlier versions (and existing security/token tokens) keeps working.
func TestWireFormatCompatibility(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	nonce, err := hex.DecodeString("000102030405060708090a0b")
	if err != nil {
		t.Fatal(err)
	}
	plain, aad := []byte("pinned wire format"), []byte("aad")

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := cipher.NewGCM(block)
	if err != nil {
		t.Skipf("cipher.NewGCM unavailable (FIPS 140-only mode): %v", err)
	}
	ct := legacy.Seal(bytes.Clone(nonce), nonce, plain, aad)

	got, err := DecryptGCM(key, ct, aad)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("DecryptGCM(legacy ciphertext) = (%q, %v), want %q", got, err, plain)
	}

	// And the reverse: our output must open with the nonce taken from its first 12 bytes.
	ours, err := EncryptGCM(key, plain, aad)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := legacy.Open(nil, ours[:12], ours[12:], aad)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("legacy Open(EncryptGCM output) = (%q, %v), want %q", opened, err, plain)
	}
}

func TestEncryptUsesFreshNonce(t *testing.T) {
	g := mustGCM(t, 0x01)
	seen := make(map[string]bool)
	for range 100 {
		ct, err := g.Encrypt([]byte("same plaintext"), []byte("aad"))
		if err != nil {
			t.Fatal(err)
		}
		nonce := string(ct[:12])
		if seen[nonce] {
			t.Fatalf("nonce %x reused", nonce)
		}
		seen[nonce] = true
	}
}

func TestDecryptRejectsTampering(t *testing.T) {
	g := mustGCM(t, 0x01)
	plain, aad := []byte("secret"), []byte("aad")
	ct, err := g.Encrypt(plain, aad)
	if err != nil {
		t.Fatal(err)
	}

	for i := range ct {
		tampered := bytes.Clone(ct)
		tampered[i] ^= 0x01
		if _, err := g.Decrypt(tampered, aad); !errors.Is(err, ErrDecryptionFailed) {
			t.Fatalf("Decrypt with byte %d flipped: err = %v, want ErrDecryptionFailed", i, err)
		}
	}
	for name, badAAD := range map[string][]byte{"wrong": []byte("other"), "nil": nil, "extended": []byte("aad!")} {
		if _, err := g.Decrypt(ct, badAAD); !errors.Is(err, ErrDecryptionFailed) {
			t.Errorf("Decrypt with %s aad: err = %v, want ErrDecryptionFailed", name, err)
		}
	}
	if _, err := g.Decrypt(ct[:len(ct)-1], aad); !errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("Decrypt truncated: err = %v, want ErrDecryptionFailed", err)
	}
	if _, err := g.Decrypt(append(bytes.Clone(ct), 0), aad); !errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("Decrypt extended: err = %v, want ErrDecryptionFailed", err)
	}
	if _, err := mustGCM(t, 0x02).Decrypt(ct, aad); !errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("Decrypt with wrong key: err = %v, want ErrDecryptionFailed", err)
	}
}

func TestDecryptTooShort(t *testing.T) {
	g := mustGCM(t, 0x01)
	for _, n := range []int{0, 1, 12, overhead - 1} {
		if _, err := g.Decrypt(make([]byte, n), nil); !errors.Is(err, ErrCiphertextTooShort) {
			t.Errorf("Decrypt(len=%d) err = %v, want ErrCiphertextTooShort", n, err)
		}
	}
	if _, err := g.Decrypt(nil, nil); !errors.Is(err, ErrCiphertextTooShort) {
		t.Errorf("Decrypt(nil) err = %v, want ErrCiphertextTooShort", err)
	}
	// Exactly the overhead is long enough to attempt authentication.
	if _, err := g.Decrypt(make([]byte, overhead), nil); !errors.Is(err, ErrDecryptionFailed) {
		t.Errorf("Decrypt(len=%d) err = %v, want ErrDecryptionFailed", overhead, err)
	}
}

func TestInvalidKeyLength(t *testing.T) {
	for _, n := range []int{0, 1, 15, 17, 23, 25, 31, 33, 64} {
		key := make([]byte, n)
		if _, err := NewGCM(key); !errors.Is(err, ErrInvalidKeyLength) {
			t.Errorf("NewGCM(len=%d) err = %v, want ErrInvalidKeyLength", n, err)
		}
		if _, err := EncryptGCM(key, []byte("msg"), nil); !errors.Is(err, ErrInvalidKeyLength) {
			t.Errorf("EncryptGCM(len=%d) err = %v, want ErrInvalidKeyLength", n, err)
		}
		if _, err := DecryptGCM(key, make([]byte, 40), nil); !errors.Is(err, ErrInvalidKeyLength) {
			t.Errorf("DecryptGCM(len=%d) err = %v, want ErrInvalidKeyLength", n, err)
		}
	}
	if _, err := NewGCM(nil); !errors.Is(err, ErrInvalidKeyLength) {
		t.Errorf("NewGCM(nil) err = %v, want ErrInvalidKeyLength", err)
	}
}

func TestUninitialized(t *testing.T) {
	ct, err := mustGCM(t, 0x01).Encrypt([]byte("a"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var nilGCM *GCM
	for name, g := range map[string]*GCM{"nil": nilGCM, "zero": {}} {
		if _, err := g.Encrypt([]byte("a"), nil); !errors.Is(err, ErrUninitialized) {
			t.Errorf("%s GCM.Encrypt err = %v, want ErrUninitialized", name, err)
		}
		if _, err := g.Decrypt(ct, nil); !errors.Is(err, ErrUninitialized) {
			t.Errorf("%s GCM.Decrypt err = %v, want ErrUninitialized", name, err)
		}
	}
}

func TestKeyIsCopied(t *testing.T) {
	key := bytes.Repeat([]byte{0x33}, 32)
	g, err := NewGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := g.Encrypt([]byte("payload"), nil)
	if err != nil {
		t.Fatal(err)
	}
	clear(key)
	if got, err := g.Decrypt(ct, nil); err != nil || string(got) != "payload" {
		t.Fatalf("Decrypt after caller cleared key = (%q, %v)", got, err)
	}
	if _, err := DecryptGCM(key, ct, nil); !errors.Is(err, ErrDecryptionFailed) {
		t.Fatalf("zeroed key decrypted ciphertext: err = %v", err)
	}
}

func TestInputsNotModified(t *testing.T) {
	g := mustGCM(t, 0x01)
	plain, aad := []byte("payload"), []byte("aad")
	plainCopy, aadCopy := bytes.Clone(plain), bytes.Clone(aad)

	ct, err := g.Encrypt(plain, aad)
	if err != nil {
		t.Fatal(err)
	}
	ctCopy := bytes.Clone(ct)
	got, err := g.Decrypt(ct, aad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(plain, plainCopy) || !bytes.Equal(aad, aadCopy) || !bytes.Equal(ct, ctCopy) {
		t.Fatal("Encrypt or Decrypt modified an input slice")
	}
	// The returned plaintext must not alias the ciphertext.
	clear(got)
	if !bytes.Equal(ct, ctCopy) {
		t.Fatal("Decrypt result aliases the ciphertext")
	}
}

func TestConcurrent(t *testing.T) {
	g := mustGCM(t, 0x88)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 10 {
				ct, err := g.Encrypt([]byte("payload"), []byte("aad"))
				if err != nil {
					t.Errorf("Encrypt: %v", err)
					return
				}
				if pt, err := g.Decrypt(ct, []byte("aad")); err != nil || string(pt) != "payload" {
					t.Errorf("Decrypt = (%q, %v)", pt, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

// fuzzSeedCiphertext is "seed plaintext" sealed with a 32-byte key of 0x24 bytes, the
// fixed nonce 000102030405060708090a0b, and aad "aad". It is a constant (not generated
// with a random nonce) so every fuzz worker process agrees on the one valid input.
const fuzzSeedCiphertext = "000102030405060708090a0b84322f1d5c9553d74a1ad6d9000fdb9c4c27288d4ec719ca3d572cba8a60"

func FuzzDecryptGCM(f *testing.F) {
	key := bytes.Repeat([]byte{0x24}, 32)
	valid, err := hex.DecodeString(fuzzSeedCiphertext)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(valid, []byte("aad"))
	f.Add([]byte{}, []byte{})
	f.Add([]byte("short"), []byte("aad"))

	f.Fuzz(func(t *testing.T, ciphertext, aad []byte) {
		plain, err := DecryptGCM(key, ciphertext, aad)
		if err != nil {
			if !errors.Is(err, ErrCiphertextTooShort) && !errors.Is(err, ErrDecryptionFailed) {
				t.Fatalf("DecryptGCM error %v wraps no expected sentinel", err)
			}
			return
		}
		// Forging a valid ciphertext is infeasible, so success implies the seed was replayed.
		if !bytes.Equal(ciphertext, valid) || !bytes.Equal(aad, []byte("aad")) || string(plain) != "seed plaintext" {
			t.Fatalf("DecryptGCM accepted a forged ciphertext %x with aad %x", ciphertext, aad)
		}
	})
}

func FuzzRoundTrip(f *testing.F) {
	g, err := NewGCM(bytes.Repeat([]byte{0x24}, 32))
	if err != nil {
		f.Fatal(err)
	}
	f.Add([]byte("plaintext"), []byte("aad"), uint(0))
	f.Add([]byte{}, []byte{}, uint(5))

	f.Fuzz(func(t *testing.T, plain, aad []byte, flip uint) {
		ct, err := g.Encrypt(plain, aad)
		if err != nil {
			t.Fatalf("Encrypt failed: %v", err)
		}
		got, err := g.Decrypt(ct, aad)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("round trip = (%x, %v), want %x", got, err, plain)
		}
		ct[flip%uint(len(ct))] ^= 0x80
		if _, err := g.Decrypt(ct, aad); !errors.Is(err, ErrDecryptionFailed) {
			t.Fatalf("Decrypt accepted a ciphertext with byte %d flipped: %v", flip%uint(len(ct)), err)
		}
	})
}
