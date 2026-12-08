package token

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/dustedcodes/go-pkg/security/aes"
	"github.com/dustedcodes/go-pkg/security/sig"
)

func testKeys() ([]byte, []byte) {
	enc := []byte{
		253, 150, 41, 236, 229, 202, 10, 148,
		19, 143, 142, 173, 2, 221, 195, 68,
		196, 180, 143, 219, 86, 140, 248, 46,
		94, 222, 169, 200, 175, 219, 104, 138,
	}
	signing := []byte("some-test-signing-key-32-bytes!!")
	return enc, signing
}

// generateLegacyV1Token emits a v1 (AES-CBC + HMAC-SHA256) token for testing LegacyKeys migration.
func generateLegacyV1Token(tb testing.TB, encKey, sigKey []byte, kind string, data []byte, ttl time.Duration) string {
	tb.Helper()
	expiry := time.Now().UTC().Add(ttl)
	plainText := fmt.Sprintf("%s.%s.%s", kind, base64.RawURLEncoding.EncodeToString(data), expiry.Format(time.RFC3339))
	ciphertext, err := aes.EncryptCBC(encKey, []byte(plainText))
	if err != nil {
		tb.Fatalf("EncryptCBC failed: %v", err)
	}
	signer, err := sig.NewSHA256(sigKey)
	if err != nil {
		tb.Fatalf("sig.NewSHA256 failed: %v", err)
	}
	signature, err := signer.Sign(ciphertext)
	if err != nil {
		tb.Fatalf("Sign failed: %v", err)
	}
	return fmt.Sprintf(
		"%s.%s",
		base64.RawURLEncoding.EncodeToString(signature),
		base64.RawURLEncoding.EncodeToString(ciphertext),
	)
}

func Test_RoundTrip(t *testing.T) {
	encryptionKey, _ := testKeys()
	tokenData := "bla bla FOO!BAR"
	duration := 30 * time.Minute

	generator, err := NewGCMGenerator("k1", encryptionKey)
	if err != nil {
		t.Fatalf("NewGCMGenerator failed: %v", err)
	}
	tok, err := generator.Generate("1", []byte(tokenData), duration)
	if err != nil {
		t.Fatalf("Unexpected error when generating token: %v", err)
	}

	validator, err := NewGCMValidator(map[string][]byte{"k1": encryptionKey})
	if err != nil {
		t.Fatalf("NewGCMValidator failed: %v", err)
	}
	verifiedData, _, err := validator.Validate("1", tok)
	if err != nil {
		t.Fatalf("Unexpected error when validating token: %v", err)
	}
	if string(verifiedData) != tokenData {
		t.Errorf("Expected: %q, Actual: %q", tokenData, string(verifiedData))
	}
}

func Test_Generate_RejectsInvalidKind(t *testing.T) {
	enc, _ := testKeys()
	g, err := NewGCMGenerator("k1", enc)
	if err != nil {
		t.Fatalf("NewGCMGenerator failed: %v", err)
	}

	for _, kind := range []string{"", "auth.session", "."} {
		if _, err := g.Generate(kind, []byte("data"), time.Minute); err == nil {
			t.Errorf("expected error for invalid kind %q", kind)
		}
	}
}

func Test_Validate_LegacyV1FailureCases(t *testing.T) {
	enc, signing := testKeys()
	v, err := NewGCMValidator(
		map[string][]byte{"k1": enc},
		LegacyKeys{EncryptionKey: enc, SigningKey: signing},
	)
	if err != nil {
		t.Fatalf("NewGCMValidator failed: %v", err)
	}

	tok := generateLegacyV1Token(t, enc, signing, "session", []byte("user-123"), time.Minute)

	// Wrong kind
	if _, _, valErr := v.Validate("reset", tok); valErr == nil {
		t.Error("expected error for wrong token kind")
	}

	// Tampered token (both trailing base64 bit malleability and payload byte flip)
	tampered := tok[:len(tok)-1] + "A"
	if tampered == tok {
		tampered = tok[:len(tok)-1] + "B"
	}
	if _, _, valErr := v.Validate("session", tampered); valErr == nil {
		t.Error("expected error for malleable/tampered trailing character")
	}

	mid := len(tok) / 2
	flippedChar := "A"
	if tok[mid] == 'A' {
		flippedChar = "B"
	}
	tamperedMid := tok[:mid] + flippedChar + tok[mid+1:]
	if _, _, valErr := v.Validate("session", tamperedMid); valErr == nil {
		t.Error("expected error for tampered ciphertext")
	}

	// Expired legacy v1 token
	expiredTok := generateLegacyV1Token(t, enc, signing, "session", []byte("user-123"), -time.Minute)
	if _, _, valErr := v.Validate("session", expiredTok); !errors.Is(valErr, ErrExpired) {
		t.Errorf("expected ErrExpired for expired v1 token, got %v", valErr)
	}

	// Empty and malformed tokens
	for _, bad := range []string{"", "nodot", "!!!.!!!"} {
		if _, _, valErr := v.Validate("session", bad); valErr == nil {
			t.Errorf("expected error for malformed token %q", bad)
		}
	}
}

func Test_GCM_KeyRotationAndLegacyMigration(t *testing.T) {
	key1 := bytes.Repeat([]byte{0x11}, 32)
	key2 := bytes.Repeat([]byte{0x22}, 32)
	legacyEnc, legacySig := testKeys()

	genK1, err := NewGCMGenerator("k1", key1)
	if err != nil {
		t.Fatalf("NewGCMGenerator(k1) failed: %v", err)
	}
	genK2, err := NewGCMGenerator("k2", key2)
	if err != nil {
		t.Fatalf("NewGCMGenerator(k2) failed: %v", err)
	}

	// Validator supports rotated keys k1 + k2 AND legacy v1 tokens during migration.
	validator, err := NewGCMValidator(
		map[string][]byte{"k1": key1, "k2": key2},
		LegacyKeys{EncryptionKey: legacyEnc, SigningKey: legacySig},
	)
	if err != nil {
		t.Fatalf("NewGCMValidator failed: %v", err)
	}

	tokV1 := generateLegacyV1Token(t, legacyEnc, legacySig, "session", []byte("legacy-user"), time.Minute)
	tokK1, err := genK1.Generate("session", []byte("user-k1"), time.Minute)
	if err != nil {
		t.Fatalf("k1 Generate failed: %v", err)
	}
	tokK2, err := genK2.Generate("session", []byte("user-k2"), time.Minute)
	if err != nil {
		t.Fatalf("k2 Generate failed: %v", err)
	}

	if !strings.HasPrefix(tokK1, "v2.k1.") || !strings.HasPrefix(tokK2, "v2.k2.") {
		t.Fatalf("unexpected v2 prefixes: %q, %q", tokK1, tokK2)
	}

	for _, tc := range []struct {
		name string
		tok  string
		want string
	}{
		{"v1 legacy", tokV1, "legacy-user"},
		{"v2 k1", tokK1, "user-k1"},
		{"v2 k2", tokK2, "user-k2"},
	} {
		got, _, valErr := validator.Validate("session", tc.tok)
		if valErr != nil {
			t.Fatalf("%s Validate failed: %v", tc.name, valErr)
		}
		if string(got) != tc.want {
			t.Errorf("%s got %q, want %q", tc.name, string(got), tc.want)
		}
	}

	// Wrong kind fails GCM AAD verification.
	if _, _, valErr := validator.Validate("reset", tokK2); valErr == nil {
		t.Error("expected error when validating v2 token with wrong kind")
	}

	// Swapping key ID in header fails GCM AAD verification even when both keys exist.
	swappedKID := strings.Replace(tokK2, "v2.k2.", "v2.k1.", 1)
	if _, _, valErr := validator.Validate("session", swappedKID); valErr == nil {
		t.Error("expected error when swapping key ID")
	}

	// Unknown key ID fails.
	unknownKID := strings.Replace(tokK2, "v2.k2.", "v2.k999.", 1)
	if _, _, valErr := validator.Validate("session", unknownKID); valErr == nil {
		t.Error("expected error for unknown key ID")
	}

	// Expired v2 token fails.
	genK2.now = func() time.Time { return time.Now().Add(-2 * time.Minute) }
	expiredV2, err := genK2.Generate("session", []byte("old"), time.Minute)
	genK2.now = time.Now
	if err != nil {
		t.Fatalf("expired Generate failed: %v", err)
	}
	if _, _, valErr := validator.Validate("session", expiredV2); !errors.Is(valErr, ErrExpired) {
		t.Errorf("expected ErrExpired for expired v2 token, got %v", valErr)
	}

	// GCM-only validator rejects legacy v1 tokens and wraps both ErrLegacyDisabled and ErrInvalidToken.
	strictV2, err := NewGCMValidator(map[string][]byte{"k2": key2})
	if err != nil {
		t.Fatalf("strict NewGCMValidator failed: %v", err)
	}
	if _, _, valErr := strictV2.Validate("session", tokV1); !errors.Is(valErr, ErrLegacyDisabled) || !errors.Is(valErr, ErrInvalidToken) {
		t.Errorf("strict v2 validator v1 err = %v, want ErrLegacyDisabled & ErrInvalidToken", valErr)
	}
}

func FuzzValidate(f *testing.F) {
	key := bytes.Repeat([]byte{0x33}, 32)
	legacyEnc, legacySig := testKeys()
	genV2, _ := NewGCMGenerator("k1", key)
	v, _ := NewGCMValidator(
		map[string][]byte{"k1": key},
		LegacyKeys{EncryptionKey: legacyEnc, SigningKey: legacySig},
	)

	tokV1 := generateLegacyV1Token(f, legacyEnc, legacySig, "session", []byte("hello"), time.Hour)
	tokV2, _ := genV2.Generate("session", []byte("hello"), time.Hour)
	f.Add("session", tokV1)
	f.Add("session", tokV2)
	f.Add("session", "")
	f.Add("session", "v2.k1.notbase64!!!")
	f.Add("bad.kind", tokV2)

	f.Fuzz(func(_ *testing.T, kind, tok string) {
		_, _, _ = v.Validate(kind, tok)
	})
}

func Test_SentinelErrorsKeyIDValidationAndValidateToken(t *testing.T) {
	key := bytes.Repeat([]byte{0x44}, 32)
	legacyEnc, legacySig := testKeys()

	// Reject non-URL-safe keyIDs.
	for _, badKID := range []string{"", "a.b", "a/b", "a?b", "k1\n", "k 1"} {
		if _, err := NewGCMGenerator(badKID, key); err == nil {
			t.Errorf("expected error for invalid keyID %q", badKID)
		}
	}

	// Zero-value Generator and Validator return ErrUninitialized rather than panicking.
	var zeroGen Generator
	if _, err := zeroGen.Generate("session", []byte("x"), time.Minute); !errors.Is(err, ErrUninitialized) {
		t.Fatalf("zero Generator err = %v, want ErrUninitialized", err)
	}
	var zeroVal Validator
	if _, err := zeroVal.ValidateToken("session", "v2.k1.abc"); !errors.Is(err, ErrUninitialized) {
		t.Fatalf("zero Validator err = %v, want ErrUninitialized", err)
	}

	genV2, err := NewGCMGenerator("k_2026-01", key)
	if err != nil {
		t.Fatalf("NewGCMGenerator failed: %v", err)
	}
	v, err := NewGCMValidator(map[string][]byte{"k_2026-01": key}, LegacyKeys{EncryptionKey: legacyEnc, SigningKey: legacySig})
	if err != nil {
		t.Fatalf("NewGCMValidator failed: %v", err)
	}

	tok, err := genV2.Generate("session", []byte("payload"), time.Minute)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	vt, err := v.ValidateToken("session", tok)
	if err != nil {
		t.Fatalf("ValidateToken failed: %v", err)
	}
	if vt.KeyID != "k_2026-01" || vt.Version != 2 || vt.IsLegacy || string(vt.Data) != "payload" {
		t.Fatalf("unexpected ValidatedToken: %+v", vt)
	}

	// Legacy v1 token reports Version=1 and IsLegacy=true.
	v1Tok := generateLegacyV1Token(t, legacyEnc, legacySig, "auth", []byte("v1-data"), time.Minute)
	vt1, err := v.ValidateToken("auth", v1Tok)
	if err != nil {
		t.Fatalf("ValidateToken v1 failed: %v", err)
	}
	if vt1.Version != 1 || !vt1.IsLegacy || string(vt1.Data) != "v1-data" {
		t.Fatalf("unexpected v1 ValidatedToken: %+v", vt1)
	}

	// CR/LF injection inside Base64 payload must be rejected to prevent token malleability.
	for _, injected := range []string{tok + "\n", tok + "\r\n", tok[:10] + "\n" + tok[10:]} {
		if _, crlfErr := v.ValidateToken("session", injected); !errors.Is(crlfErr, ErrInvalidToken) {
			t.Errorf("CR/LF injected token %q err = %v, want ErrInvalidToken", injected, crlfErr)
		}
	}

	// Non-positive TTL rejected with ErrInvalidTTL.
	for _, badTTL := range []time.Duration{0, -time.Second} {
		if _, ttlErr := genV2.Generate("session", []byte("x"), badTTL); !errors.Is(ttlErr, ErrInvalidTTL) {
			t.Errorf("Generate(ttl=%v) err = %v, want ErrInvalidTTL", badTTL, ttlErr)
		}
	}

	// Expired token wraps ErrExpired (distinct from ErrInvalidToken).
	genV2.now = func() time.Time { return time.Now().Add(-2 * time.Minute) }
	expTok, err := genV2.Generate("session", []byte("old"), time.Minute)
	genV2.now = time.Now
	if err != nil {
		t.Fatalf("Generate expired failed: %v", err)
	}
	if _, err := v.ValidateToken("session", expTok); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired token err = %v, want ErrExpired", err)
	}

	// Unknown key ID wraps both ErrUnknownKeyID and ErrInvalidToken.
	unknown := strings.Replace(tok, "v2.k_2026-01.", "v2.other.", 1)
	if _, err := v.ValidateToken("session", unknown); !errors.Is(err, ErrUnknownKeyID) || !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("unknown keyID err = %v, want ErrUnknownKeyID & ErrInvalidToken", err)
	}
}
