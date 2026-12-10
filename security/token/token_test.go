package token

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dustedcodes/go-pkg/security/aescrypt"
	"github.com/dustedcodes/go-pkg/security/rng"
)

// testKey returns a 32-byte key filled with b.
func testKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// newPair returns a generator for keyID/key and a validator whose ring holds only that key.
func newPair(t *testing.T, keyID string, key []byte) (*Generator, *Validator) {
	t.Helper()
	gen, err := NewGenerator(keyID, key)
	if err != nil {
		t.Fatalf("NewGenerator(%q) failed: %v", keyID, err)
	}
	val, err := NewValidator(map[string][]byte{keyID: key})
	if err != nil {
		t.Fatalf("NewValidator(%q) failed: %v", keyID, err)
	}
	return gen, val
}

// mustGenerate issues a token or fails the test.
func mustGenerate(t *testing.T, gen *Generator, kind string, data []byte, ttl time.Duration) string {
	t.Helper()
	tok, err := gen.Generate(kind, data, ttl)
	if err != nil {
		t.Fatalf("Generate(%q) failed: %v", kind, err)
	}
	return tok
}

// sealToken encrypts an arbitrary plaintext with the token AAD, producing a correctly
// authenticated token whose plaintext may be malformed.
func sealToken(t *testing.T, keyID string, key []byte, kind string, plain []byte) string {
	t.Helper()
	g, err := aescrypt.NewGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := g.Encrypt(plain, tokenAAD(keyID, kind))
	if err != nil {
		t.Fatal(err)
	}
	return tokenVersion + "." + keyID + "." + base64.RawURLEncoding.EncodeToString(ct)
}

func TestRoundTrip(t *testing.T) {
	allBytes := make([]byte, 256)
	for i := range allBytes {
		allBytes[i] = byte(i)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"text", []byte("user-42")},
		{"binary", allBytes},
		{"dots and newlines", []byte("a.b.c\r\n.")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				gen, val := newPair(t, "k_2026-01", testKey(0x11))
				const ttl = 90*time.Minute + 123*time.Nanosecond
				tok := mustGenerate(t, gen, "session", tc.data, ttl)
				if !strings.HasPrefix(tok, "v1.k_2026-01.") {
					t.Fatalf("token %q lacks the v1.<keyID>. prefix", tok)
				}

				vt, err := val.Validate("session", tok)
				if err != nil {
					t.Fatalf("Validate failed: %v", err)
				}
				if !bytes.Equal(vt.Data, tc.data) || vt.Data == nil {
					t.Errorf("Data = %#v, want %#v (non-nil)", vt.Data, tc.data)
				}
				if vt.KeyID != "k_2026-01" {
					t.Errorf("KeyID = %q, want k_2026-01", vt.KeyID)
				}
				if want := time.Now().Add(ttl).UTC(); !vt.ExpiresAt.Equal(want) || vt.ExpiresAt.Location() != time.UTC {
					t.Errorf("ExpiresAt = %v, want %v in UTC", vt.ExpiresAt, want)
				}
			})
		})
	}
}

func TestExpiryBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gen, val := newPair(t, "k1", testKey(0x11))
		tok := mustGenerate(t, gen, "session", []byte("x"), time.Minute)

		time.Sleep(time.Minute)
		if _, err := val.Validate("session", tok); err != nil {
			t.Fatalf("Validate at exactly the expiry time failed: %v", err)
		}

		time.Sleep(time.Nanosecond)
		_, err := val.Validate("session", tok)
		if !errors.Is(err, ErrExpired) {
			t.Fatalf("Validate 1ns after expiry err = %v, want ErrExpired", err)
		}
		if errors.Is(err, ErrInvalid) {
			t.Fatalf("ErrExpired must not wrap ErrInvalid: %v", err)
		}
	})
}

func TestExpiryBeforeUnixEpochAndFarFuture(t *testing.T) {
	for _, expiry := range []time.Time{
		time.Date(1900, 1, 1, 0, 0, 0, 1, time.UTC),
		time.Date(2500, 12, 31, 23, 59, 59, 999_999_999, time.UTC),
	} {
		got, data, ok := decodePlaintext(encodePlaintext(expiry, []byte("d")))
		if !ok || !got.Equal(expiry) || string(data) != "d" {
			t.Errorf("plaintext round trip of %v = (%v, %q, %v)", expiry, got, data, ok)
		}
	}
}

func TestKeyRotation(t *testing.T) {
	gen1, err := NewGenerator("k1", testKey(0x11))
	if err != nil {
		t.Fatal(err)
	}
	gen2, err := NewGenerator("k2", testKey(0x22))
	if err != nil {
		t.Fatal(err)
	}
	both, err := NewValidator(map[string][]byte{"k1": testKey(0x11), "k2": testKey(0x22)})
	if err != nil {
		t.Fatal(err)
	}
	onlyK2, err := NewValidator(map[string][]byte{"k2": testKey(0x22)})
	if err != nil {
		t.Fatal(err)
	}

	tok1 := mustGenerate(t, gen1, "session", []byte("from-k1"), time.Hour)
	tok2 := mustGenerate(t, gen2, "session", []byte("from-k2"), time.Hour)

	for _, tc := range []struct{ tok, data, keyID string }{{tok1, "from-k1", "k1"}, {tok2, "from-k2", "k2"}} {
		vt, err := both.Validate("session", tc.tok)
		if err != nil || string(vt.Data) != tc.data || vt.KeyID != tc.keyID {
			t.Errorf("Validate(%s token) = (%+v, %v)", tc.keyID, vt, err)
		}
	}
	// After the old key is retired, its tokens are rejected as unknown.
	if _, err := onlyK2.Validate("session", tok1); !errors.Is(err, ErrUnknownKeyID) || !errors.Is(err, ErrInvalid) {
		t.Errorf("retired key err = %v, want ErrUnknownKeyID and ErrInvalid", err)
	}
}

func TestKindBinding(t *testing.T) {
	gen, val := newPair(t, "k1", testKey(0x11))
	tok := mustGenerate(t, gen, "password-reset", []byte("u1"), time.Hour)

	_, err := val.Validate("email-verify", tok)
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("Validate with another kind err = %v, want ErrInvalid", err)
	}
}

// TestKeyIDBinding swaps the key ID in a token's header between two key IDs that share
// the same key: only the AAD binding can reject it.
func TestKeyIDBinding(t *testing.T) {
	key := testKey(0x11)
	gen, err := NewGenerator("k1", key)
	if err != nil {
		t.Fatal(err)
	}
	val, err := NewValidator(map[string][]byte{"k1": key, "k2": key})
	if err != nil {
		t.Fatal(err)
	}
	tok := mustGenerate(t, gen, "session", []byte("u1"), time.Hour)
	swapped := strings.Replace(tok, "v1.k1.", "v1.k2.", 1)

	if _, err := val.Validate("session", swapped); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("Validate with swapped key ID err = %v, want ErrInvalid (authentication failure)", err)
	}
}

func TestSameKeyIDDifferentKey(t *testing.T) {
	gen, _ := newPair(t, "k1", testKey(0x11))
	_, val := newPair(t, "k1", testKey(0x22))
	tok := mustGenerate(t, gen, "session", []byte("u1"), time.Hour)

	if _, err := val.Validate("session", tok); !errors.Is(err, ErrInvalid) || errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("Validate with a different key under the same ID err = %v, want ErrInvalid", err)
	}
}

func TestTamperedCiphertext(t *testing.T) {
	gen, val := newPair(t, "k1", testKey(0x11))
	tok := mustGenerate(t, gen, "session", []byte("payload"), time.Hour)
	prefix := "v1.k1."
	ct, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(tok, prefix))
	if err != nil {
		t.Fatal(err)
	}

	for i := range ct {
		tampered := bytes.Clone(ct)
		tampered[i] ^= 0x01
		forged := prefix + base64.RawURLEncoding.EncodeToString(tampered)
		if _, err := val.Validate("session", forged); !errors.Is(err, ErrInvalid) {
			t.Fatalf("Validate with ciphertext byte %d flipped err = %v, want ErrInvalid", i, err)
		}
	}
}

func TestMalformedTokens(t *testing.T) {
	gen, val := newPair(t, "k1", testKey(0x11))
	tok := mustGenerate(t, gen, "session", []byte("payload"), time.Hour)
	payload := strings.TrimPrefix(tok, "v1.k1.")

	for name, malformed := range map[string]string{
		"empty":               "",
		"no dots":             "not-a-token",
		"two parts":           "abc.def",
		"wrong version":       "v2.k1." + payload,
		"empty key ID":        "v1.." + payload,
		"invalid key ID":      "v1.bad!id." + payload,
		"four parts":          "v1.k1." + payload + ".x",
		"not base64":          "v1.k1.not!base64",
		"padded base64":       tok + "==",
		"CR":                  tok[:10] + "\r" + tok[10:],
		"LF":                  tok[:10] + "\n" + tok[10:],
		"trailing newline":    tok + "\n",
		"truncated":           tok[:len(tok)-4],
		"too short to decode": "v1.k1.AAAA",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := val.Validate("session", malformed)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Validate(%q) err = %v, want ErrInvalid", malformed, err)
			}
			if errors.Is(err, ErrUnknownKeyID) {
				t.Fatalf("Validate(%q) must not wrap ErrUnknownKeyID: %v", malformed, err)
			}
		})
	}
}

// TestNonCanonicalBase64 changes the unused low bits of the final base64 character, which a
// lenient decoder would accept as the same bytes.
func TestNonCanonicalBase64(t *testing.T) {
	gen, val := newPair(t, "k1", testKey(0x11))
	for size := range 3 {
		tok := mustGenerate(t, gen, "session", bytes.Repeat([]byte{'x'}, size), time.Hour)
		if len(strings.TrimPrefix(tok, "v1.k1."))%4 == 0 {
			continue // no unused bits
		}
		last := strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", tok[len(tok)-1])
		alt := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"[last^1]
		if _, err := val.Validate("session", tok[:len(tok)-1]+string(alt)); !errors.Is(err, ErrInvalid) {
			t.Errorf("non-canonical base64 err = %v, want ErrInvalid", err)
		}
	}
}

func TestMalformedPlaintext(t *testing.T) {
	key := testKey(0x11)
	_, val := newPair(t, "k1", key)
	badNanos := encodePlaintext(time.Now().Add(time.Hour), nil)
	copy(badNanos[8:], []byte{0x3b, 0x9a, 0xca, 0x00}) // 1e9 nanoseconds

	for name, plain := range map[string][]byte{
		"empty":             {},
		"short expiry":      make([]byte, expirySize-1),
		"nanoseconds >= 1s": badNanos,
	} {
		t.Run(name, func(t *testing.T) {
			tok := sealToken(t, "k1", key, "session", plain)
			if _, err := val.Validate("session", tok); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Validate(authentic token with %s plaintext) err = %v, want ErrInvalid", name, err)
			}
		})
	}
}

func TestMaxLength(t *testing.T) {
	gen, val := newPair(t, "k1", testKey(0x11))

	// Largest data whose token fits: "v1.k1." + base64(nonce, expiry, data, tag).
	maxData := 0
	for len("v1.k1.")+base64.RawURLEncoding.EncodedLen(28+expirySize+maxData+1) <= MaxLength {
		maxData++
	}

	tok := mustGenerate(t, gen, "session", bytes.Repeat([]byte{'x'}, maxData), time.Hour)
	if len(tok) > MaxLength {
		t.Fatalf("token of %d bytes exceeds MaxLength", len(tok))
	}
	if _, err := val.Validate("session", tok); err != nil {
		t.Fatalf("Validate(largest token) failed: %v", err)
	}
	if _, err := gen.Generate("session", bytes.Repeat([]byte{'x'}, maxData+1), time.Hour); !errors.Is(err, ErrTooLong) {
		t.Fatalf("Generate(%d bytes) err = %v, want ErrTooLong", maxData+1, err)
	}

	_, err := val.Validate("session", "v1.k1."+strings.Repeat("A", MaxLength))
	if !errors.Is(err, ErrInvalid) || !errors.Is(err, ErrTooLong) {
		t.Errorf("Validate(oversized) err = %v, want ErrInvalid wrapping ErrTooLong", err)
	}
}

func TestGenerateInvalidArguments(t *testing.T) {
	gen, _ := newPair(t, "k1", testKey(0x11))
	for _, kind := range []string{"", ".", "a.b", ".a", "a."} {
		if _, err := gen.Generate(kind, nil, time.Hour); !errors.Is(err, ErrInvalidKind) {
			t.Errorf("Generate(kind=%q) err = %v, want ErrInvalidKind", kind, err)
		}
	}
	for _, ttl := range []time.Duration{0, -time.Nanosecond, -time.Hour} {
		if _, err := gen.Generate("session", nil, ttl); !errors.Is(err, ErrInvalidTTL) {
			t.Errorf("Generate(ttl=%v) err = %v, want ErrInvalidTTL", ttl, err)
		}
	}
}

func TestValidateInvalidKind(t *testing.T) {
	gen, val := newPair(t, "k1", testKey(0x11))
	tok := mustGenerate(t, gen, "session", nil, time.Hour)
	for _, kind := range []string{"", "a.b"} {
		if _, err := val.Validate(kind, tok); !errors.Is(err, ErrInvalidKind) {
			t.Errorf("Validate(kind=%q) err = %v, want ErrInvalidKind", kind, err)
		}
	}
}

func TestNewGeneratorErrors(t *testing.T) {
	for _, keyID := range []string{"", "a.b", "a b", "ü", "k/1", "k+1"} {
		if _, err := NewGenerator(keyID, testKey(0x11)); !errors.Is(err, ErrInvalidKeyID) {
			t.Errorf("NewGenerator(%q) err = %v, want ErrInvalidKeyID", keyID, err)
		}
	}
	for _, n := range []int{0, 15, 31, 33} {
		_, err := NewGenerator("k1", make([]byte, n))
		if !errors.Is(err, ErrInvalidKey) || !errors.Is(err, aescrypt.ErrInvalidKeyLength) {
			t.Errorf("NewGenerator(key len %d) err = %v, want ErrInvalidKey wrapping aescrypt.ErrInvalidKeyLength", n, err)
		}
	}
}

func TestNewValidatorErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		keys map[string][]byte
		want error
	}{
		"nil ring":       {nil, ErrNoKeys},
		"empty ring":     {map[string][]byte{}, ErrNoKeys},
		"empty key ID":   {map[string][]byte{"": testKey(1)}, ErrInvalidKeyID},
		"dotted key ID":  {map[string][]byte{"a.b": testKey(1)}, ErrInvalidKeyID},
		"short key":      {map[string][]byte{"k1": make([]byte, 8)}, ErrInvalidKey},
		"one bad of two": {map[string][]byte{"k1": testKey(1), "k2": nil}, ErrInvalidKey},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewValidator(tc.keys); !errors.Is(err, tc.want) {
				t.Fatalf("NewValidator err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestKeysAreCopied(t *testing.T) {
	genKey, ringKey := testKey(0x11), testKey(0x11)
	ring := map[string][]byte{"k1": ringKey}
	gen, err := NewGenerator("k1", genKey)
	if err != nil {
		t.Fatal(err)
	}
	val, err := NewValidator(ring)
	if err != nil {
		t.Fatal(err)
	}
	clear(genKey)
	clear(ringKey)
	delete(ring, "k1")
	ring["k2"] = testKey(0x22)

	tok := mustGenerate(t, gen, "session", []byte("u1"), time.Hour)
	if vt, err := val.Validate("session", tok); err != nil || string(vt.Data) != "u1" {
		t.Fatalf("Validate after caller mutated keys = (%+v, %v)", vt, err)
	}
}

func TestUninitialized(t *testing.T) {
	var nilGen *Generator
	for name, g := range map[string]*Generator{"nil": nilGen, "zero": {}} {
		if _, err := g.Generate("session", nil, time.Hour); !errors.Is(err, ErrUninitialized) {
			t.Errorf("%s Generator.Generate err = %v, want ErrUninitialized", name, err)
		}
	}
	var nilVal *Validator
	for name, v := range map[string]*Validator{"nil": nilVal, "zero": {}} {
		if _, err := v.Validate("session", "v1.k1.AAAA"); !errors.Is(err, ErrUninitialized) {
			t.Errorf("%s Validator.Validate err = %v, want ErrUninitialized", name, err)
		}
	}
}

func TestConcurrent(t *testing.T) {
	gen, val := newPair(t, "k1", testKey(0x11))
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			for j := range 20 {
				data := fmt.Appendf(nil, "%d-%d", i, j)
				tok, err := gen.Generate("session", data, time.Hour)
				if err != nil {
					t.Errorf("Generate: %v", err)
					return
				}
				if vt, err := val.Validate("session", tok); err != nil || !bytes.Equal(vt.Data, data) {
					t.Errorf("Validate = (%+v, %v), want %q", vt, err, data)
					return
				}
			}
		})
	}
	wg.Wait()
}

func FuzzValidate(f *testing.F) {
	key := testKey(0x33)
	gen, err := NewGenerator("k1", key)
	if err != nil {
		f.Fatal(err)
	}
	val, err := NewValidator(map[string][]byte{"k1": key})
	if err != nil {
		f.Fatal(err)
	}
	tok, err := gen.Generate("session", []byte("hello"), 100*365*24*time.Hour)
	if err != nil {
		f.Fatal(err)
	}
	random, err := rng.Base64URL(64)
	if err != nil {
		f.Fatal(err)
	}
	f.Add("session", tok)
	f.Add("session", "")
	f.Add("session", "v1.k1.notbase64!!!")
	f.Add("session", "v1..abc")
	f.Add("session", "v1.k1."+random)
	f.Add("bad.kind", tok)

	f.Fuzz(func(t *testing.T, kind, tok string) {
		vt, err := val.Validate(kind, tok)
		if err != nil {
			for _, sentinel := range []error{ErrInvalid, ErrInvalidKind, ErrExpired} {
				if errors.Is(err, sentinel) {
					return
				}
			}
			t.Fatalf("Validate(%q, %q) error %v wraps no expected sentinel", kind, tok, err)
		}
		// Forging a token is infeasible: any accepted token must be one the generator issued
		// (every seed token is kind "session" with data "hello").
		if kind != "session" || string(vt.Data) != "hello" || vt.KeyID != "k1" {
			t.Fatalf("Validate accepted a forged token: kind=%q, result=%+v", kind, vt)
		}
	})
}
