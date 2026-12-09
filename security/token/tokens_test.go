package token

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func testKey() []byte {
	return []byte{
		253, 150, 41, 236, 229, 202, 10, 148,
		19, 143, 142, 173, 2, 221, 195, 68,
		196, 180, 143, 219, 86, 140, 248, 46,
		94, 222, 169, 200, 175, 219, 104, 138,
	}
}

func Test_RoundTrip(t *testing.T) {
	encryptionKey := testKey()
	tokenData := "bla bla FOO!BAR"
	duration := 30 * time.Minute

	generator, err := NewGenerator("k1", encryptionKey)
	if err != nil {
		t.Fatalf("NewGenerator failed: %v", err)
	}
	tok, err := generator.Generate("1", []byte(tokenData), duration)
	if err != nil {
		t.Fatalf("Unexpected error when generating token: %v", err)
	}

	validator, err := NewValidator(map[string][]byte{"k1": encryptionKey})
	if err != nil {
		t.Fatalf("NewValidator failed: %v", err)
	}
	vt, err := validator.Validate("1", tok)
	if err != nil {
		t.Fatalf("Unexpected error when validating token: %v", err)
	}
	if string(vt.Data) != tokenData {
		t.Errorf("Expected: %q, Actual: %q", tokenData, string(vt.Data))
	}
}

func Test_Generate_RejectsInvalidKind(t *testing.T) {
	enc := testKey()
	g, err := NewGenerator("k1", enc)
	if err != nil {
		t.Fatalf("NewGenerator failed: %v", err)
	}

	for _, kind := range []string{"", "auth.session", "."} {
		if _, err := g.Generate(kind, []byte("data"), time.Minute); !errors.Is(err, ErrInvalidKind) {
			t.Errorf("Generate(%q) err = %v, want ErrInvalidKind", kind, err)
		}
	}
}

func Test_GCM_KeyRotationAndValidation(t *testing.T) {
	key1 := bytes.Repeat([]byte{0x11}, 32)
	key2 := bytes.Repeat([]byte{0x22}, 32)

	genK1, err := NewGenerator("k1", key1)
	if err != nil {
		t.Fatalf("NewGenerator(k1) failed: %v", err)
	}
	genK2, err := NewGenerator("k2", key2)
	if err != nil {
		t.Fatalf("NewGenerator(k2) failed: %v", err)
	}

	validator, err := NewValidator(map[string][]byte{"k1": key1, "k2": key2})
	if err != nil {
		t.Fatalf("NewValidator failed: %v", err)
	}

	tokK1, err := genK1.Generate("session", []byte("user-k1"), time.Minute)
	if err != nil {
		t.Fatalf("k1 Generate failed: %v", err)
	}
	tokK2, err := genK2.Generate("session", []byte("user-k2"), time.Minute)
	if err != nil {
		t.Fatalf("k2 Generate failed: %v", err)
	}

	if !strings.HasPrefix(tokK1, tokenVersion+".k1.") || !strings.HasPrefix(tokK2, tokenVersion+".k2.") {
		t.Fatalf("unexpected token prefixes: %q, %q", tokK1, tokK2)
	}

	for _, tc := range []struct {
		name  string
		tok   string
		want  string
		keyID string
	}{
		{"k1", tokK1, "user-k1", "k1"},
		{"k2", tokK2, "user-k2", "k2"},
	} {
		vt, valErr := validator.Validate("session", tc.tok)
		if valErr != nil {
			t.Fatalf("%s Validate failed: %v", tc.name, valErr)
		}
		if string(vt.Data) != tc.want || vt.KeyID != tc.keyID {
			t.Errorf("%s got (%q, %q), want (%q, %q)", tc.name, string(vt.Data), vt.KeyID, tc.want, tc.keyID)
		}
	}

	// Wrong kind fails GCM AAD verification.
	if _, valErr := validator.Validate("reset", tokK2); !errors.Is(valErr, ErrInvalid) {
		t.Errorf("wrong kind err = %v, want ErrInvalid", valErr)
	}

	// Swapping key ID in header fails GCM AAD verification even when both keys exist.
	swappedKID := strings.Replace(tokK2, tokenVersion+".k2.", tokenVersion+".k1.", 1)
	if _, valErr := validator.Validate("session", swappedKID); !errors.Is(valErr, ErrInvalid) {
		t.Errorf("swapped key ID err = %v, want ErrInvalid", valErr)
	}

	// Tampered payload fails authentication.
	tampered := tokK2[:len(tokK2)-1] + "A"
	if tampered == tokK2 {
		tampered = tokK2[:len(tokK2)-1] + "B"
	}
	if _, valErr := validator.Validate("session", tampered); !errors.Is(valErr, ErrInvalid) {
		t.Errorf("tampered token err = %v, want ErrInvalid", valErr)
	}

	// Unknown (but syntactically valid) key ID wraps both ErrUnknownKeyID and ErrInvalid.
	unknownKID := strings.Replace(tokK2, tokenVersion+".k2.", tokenVersion+".k999.", 1)
	if _, valErr := validator.Validate("session", unknownKID); !errors.Is(valErr, ErrUnknownKeyID) || !errors.Is(valErr, ErrInvalid) {
		t.Errorf("unknown key ID err = %v, want ErrUnknownKeyID & ErrInvalid", valErr)
	}

	// Empty or syntactically invalid key ID returns ErrInvalid only (not ErrUnknownKeyID).
	for _, malformed := range []string{
		"",
		"not-a-token",
		"abc.def",
		"v2.k2.abc",
		tokenVersion + "..abc",
		tokenVersion + ".bad!id.abc",
		tokenVersion + ".k2.a.b",
		tokenVersion + ".k2.not!base64",
	} {
		_, valErr := validator.Validate("session", malformed)
		if !errors.Is(valErr, ErrInvalid) {
			t.Errorf("Validate(%q) err = %v, want ErrInvalid", malformed, valErr)
		}
		if errors.Is(valErr, ErrUnknownKeyID) {
			t.Errorf("Validate(%q) must not wrap ErrUnknownKeyID, got %v", malformed, valErr)
		}
	}

	// Expired token fails with ErrExpired.
	genK2.now = func() time.Time { return time.Now().Add(-2 * time.Minute) }
	expiredTok, err := genK2.Generate("session", []byte("old"), time.Minute)
	genK2.now = time.Now
	if err != nil {
		t.Fatalf("expired Generate failed: %v", err)
	}
	if _, valErr := validator.Validate("session", expiredTok); !errors.Is(valErr, ErrExpired) {
		t.Errorf("expected ErrExpired for expired token, got %v", valErr)
	}
}

func FuzzValidate(f *testing.F) {
	key := bytes.Repeat([]byte{0x33}, 32)
	gen, _ := NewGenerator("k1", key)
	v, _ := NewValidator(map[string][]byte{"k1": key})

	tok, _ := gen.Generate("session", []byte("hello"), time.Hour)
	f.Add("session", tok)
	f.Add("session", "")
	f.Add("session", tokenVersion+".k1.notbase64!!!")
	f.Add("session", tokenVersion+"..abc")
	f.Add("bad.kind", tok)

	f.Fuzz(func(_ *testing.T, kind, tok string) {
		_, _ = v.Validate(kind, tok)
	})
}

func Test_SentinelErrorsKeyIDValidationAndValidate(t *testing.T) {
	key := bytes.Repeat([]byte{0x44}, 32)

	// Reject non-URL-safe keyIDs.
	for _, badKID := range []string{"", "a.b", "a/b", "a?b", "k1\n", "k 1"} {
		if _, err := NewGenerator(badKID, key); !errors.Is(err, ErrInvalidKeyID) {
			t.Errorf("NewGenerator(%q) err = %v, want ErrInvalidKeyID", badKID, err)
		}
	}

	// Nil and zero-value Generator and Validator return ErrUninitialized rather than panicking.
	var nilGen *Generator
	if _, err := nilGen.Generate("session", []byte("x"), time.Minute); !errors.Is(err, ErrUninitialized) {
		t.Fatalf("nil Generator err = %v, want ErrUninitialized", err)
	}
	var zeroGen Generator
	if _, err := zeroGen.Generate("session", []byte("x"), time.Minute); !errors.Is(err, ErrUninitialized) {
		t.Fatalf("zero Generator err = %v, want ErrUninitialized", err)
	}
	var nilVal *Validator
	if _, err := nilVal.Validate("session", tokenVersion+".k1.abc"); !errors.Is(err, ErrUninitialized) {
		t.Fatalf("nil Validator err = %v, want ErrUninitialized", err)
	}
	var zeroVal Validator
	if _, err := zeroVal.Validate("session", tokenVersion+".k1.abc"); !errors.Is(err, ErrUninitialized) {
		t.Fatalf("zero Validator err = %v, want ErrUninitialized", err)
	}

	gen, err := NewGenerator("k_2026-01", key)
	if err != nil {
		t.Fatalf("NewGenerator failed: %v", err)
	}
	v, err := NewValidator(map[string][]byte{"k_2026-01": key})
	if err != nil {
		t.Fatalf("NewValidator failed: %v", err)
	}

	// Invalid kind checked before token validation.
	if _, kindErr := v.Validate("bad.kind", ""); !errors.Is(kindErr, ErrInvalidKind) {
		t.Fatalf("Validate(bad.kind, \"\") err = %v, want ErrInvalidKind", kindErr)
	}

	tok, err := gen.Generate("session", []byte("payload"), time.Minute)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	vt, err := v.Validate("session", tok)
	if err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if vt.KeyID != "k_2026-01" || string(vt.Data) != "payload" || vt.ValidUntil.IsZero() {
		t.Fatalf("unexpected Validated: %+v", vt)
	}

	// CR/LF injection inside Base64 payload must be rejected to prevent token malleability.
	for _, injected := range []string{tok + "\n", tok + "\r\n", tok[:10] + "\n" + tok[10:]} {
		if _, crlfErr := v.Validate("session", injected); !errors.Is(crlfErr, ErrInvalid) {
			t.Errorf("CR/LF injected token %q err = %v, want ErrInvalid", injected, crlfErr)
		}
	}

	// Non-positive TTL rejected with ErrInvalidTTL.
	for _, badTTL := range []time.Duration{0, -time.Second} {
		if _, ttlErr := gen.Generate("session", []byte("x"), badTTL); !errors.Is(ttlErr, ErrInvalidTTL) {
			t.Errorf("Generate(ttl=%v) err = %v, want ErrInvalidTTL", badTTL, ttlErr)
		}
	}

	// Expired token wraps ErrExpired (distinct from ErrInvalid).
	gen.now = func() time.Time { return time.Now().Add(-2 * time.Minute) }
	expTok, err := gen.Generate("session", []byte("old"), time.Minute)
	gen.now = time.Now
	if err != nil {
		t.Fatalf("Generate expired failed: %v", err)
	}
	if _, err := v.Validate("session", expTok); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired token err = %v, want ErrExpired", err)
	}

	// Unknown key ID wraps both ErrUnknownKeyID and ErrInvalid.
	unknown := strings.Replace(tok, tokenVersion+".k_2026-01.", tokenVersion+".other.", 1)
	if _, err := v.Validate("session", unknown); !errors.Is(err, ErrUnknownKeyID) || !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown keyID err = %v, want ErrUnknownKeyID & ErrInvalid", err)
	}
}

func Test_GeneratorAndValidator_Concurrent(t *testing.T) {
	key := bytes.Repeat([]byte{0x55}, 32)
	gen, err := NewGenerator("k1", key)
	if err != nil {
		t.Fatalf("NewGenerator: %v", err)
	}
	val, err := NewValidator(map[string][]byte{"k1": key})
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 10 {
				tok, genErr := gen.Generate("session", []byte("user"), time.Minute)
				if genErr != nil {
					t.Errorf("Generate: %v", genErr)
					return
				}
				vt, valErr := val.Validate("session", tok)
				if valErr != nil || string(vt.Data) != "user" {
					t.Errorf("Validate = (%+v, %v)", vt, valErr)
				}
			}
		})
	}
	wg.Wait()
}
