package token

import (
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
	if _, _, err := v.Validate("session", expiredTok); err == nil {
		t.Error("expected error for expired token")
	}

	// Empty and malformed tokens
	for _, bad := range []string{"", "nodot", "!!!.!!!"} {
		if _, _, err := v.Validate("session", bad); err == nil {
			t.Errorf("expected error for malformed token %q", bad)
		}
	}
}
