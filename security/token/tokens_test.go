package token

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"
)

func testKeys() ([]byte, []byte) {
	enc := []byte{
		253, 150, 41, 236, 229, 202, 10, 148,
		19, 143, 142, 173, 2, 221, 195, 68,
		196, 180, 143, 219, 86, 140, 248, 46,
		94, 222, 169, 200, 175, 219, 104, 138,
	}
	sig := []byte("some-test-signing-key-32-bytes!!")
	return enc, sig
}

func Test_RoundTrip(t *testing.T) {
	encryptionKey, signingKey := testKeys()
	tokenData := "bla bla FOO!BAR"
	duration := 30 * time.Minute

	generator := NewGenerator(encryptionKey, signingKey)
	tok, err := generator.Generate("1", []byte(tokenData), duration)
	if err != nil {
		t.Fatalf("Unexpected error when generating token: %v", err)
	}

	validator := NewValidator(encryptionKey, signingKey)
	verifiedData, _, err := validator.Validate("1", tok)
	if err != nil {
		t.Fatalf("Unexpected error when validating token: %v", err)
	}
	if string(verifiedData) != tokenData {
		t.Errorf("Expected: %q, Actual: %q", tokenData, string(verifiedData))
	}
}

func Test_Generate_RejectsInvalidKind(t *testing.T) {
	enc, sig := testKeys()
	g := NewGenerator(enc, sig)

	for _, kind := range []string{"", "auth.session", "."} {
		if _, err := g.Generate(kind, []byte("data"), time.Minute); err == nil {
			t.Errorf("expected error for invalid kind %q", kind)
		}
	}
}

func Test_Validate_FailureCases(t *testing.T) {
	enc, sig := testKeys()
	g := NewGenerator(enc, sig)
	v := NewValidator(enc, sig)

	tok, err := g.Generate("session", []byte("user-123"), time.Minute)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}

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

	// Expired token
	expiredTok, err := g.Generate("session", []byte("user-123"), -time.Minute)
	if err != nil {
		t.Fatalf("Generate failed: %v", err)
	}
	if _, _, valErr := v.Validate("session", expiredTok); valErr == nil {
		t.Error("expected error for expired token")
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

	genV1 := NewGenerator(legacyEnc, legacySig)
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

	tokV1, err := genV1.Generate("session", []byte("legacy-user"), time.Minute)
	if err != nil {
		t.Fatalf("v1 Generate failed: %v", err)
	}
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
	expiredV2, err := genK2.Generate("session", []byte("old"), -time.Second)
	if err != nil {
		t.Fatalf("expired Generate failed: %v", err)
	}
	if _, _, valErr := validator.Validate("session", expiredV2); valErr == nil {
		t.Error("expected error for expired v2 token")
	}

	// GCM-only validator rejects legacy v1 tokens.
	strictV2, err := NewGCMValidator(map[string][]byte{"k2": key2})
	if err != nil {
		t.Fatalf("strict NewGCMValidator failed: %v", err)
	}
	if _, _, valErr := strictV2.Validate("session", tokV1); valErr == nil {
		t.Error("expected strict v2 validator to reject v1 token")
	}
}

func FuzzValidate(f *testing.F) {
	key := bytes.Repeat([]byte{0x33}, 32)
	legacyEnc, legacySig := testKeys()
	genV1 := NewGenerator(legacyEnc, legacySig)
	genV2, _ := NewGCMGenerator("k1", key)
	v, _ := NewGCMValidator(
		map[string][]byte{"k1": key},
		LegacyKeys{EncryptionKey: legacyEnc, SigningKey: legacySig},
	)

	tokV1, _ := genV1.Generate("session", []byte("hello"), time.Hour)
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

	// Zero-value Generator returns ErrUninitialized rather than panicking.
	var zeroGen Generator
	if _, err := zeroGen.Generate("session", []byte("x"), time.Minute); !errors.Is(err, ErrUninitialized) {
		t.Fatalf("zero Generator err = %v, want ErrUninitialized", err)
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

	// Expired token wraps ErrExpired.
	expTok, err := genV2.Generate("session", []byte("old"), -time.Second)
	if err != nil {
		t.Fatalf("Generate expired failed: %v", err)
	}
	if _, err := v.ValidateToken("session", expTok); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired token err = %v, want ErrExpired", err)
	}

	// Unknown key ID wraps ErrUnknownKeyID.
	unknown := strings.Replace(tok, "v2.k_2026-01.", "v2.other.", 1)
	if _, err := v.ValidateToken("session", unknown); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("unknown keyID err = %v, want ErrUnknownKeyID", err)
	}
}
