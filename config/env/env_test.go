package env

import (
	"strings"
	"testing"
	"time"
)

func TestGetters(t *testing.T) {
	if got := GetOrDefault("UNSET_TEST_KEY", "fallback"); got != "fallback" {
		t.Errorf("got %q, want fallback", got)
	}
	t.Setenv("TEST_STR_KEY", "value")
	if got := GetOrDefault("TEST_STR_KEY", "fallback"); got != "value" {
		t.Errorf("got %q, want value", got)
	}
	t.Setenv("TEST_EMPTY_STR_KEY", "   ")
	if got := GetNonEmptyOrDefault("TEST_EMPTY_STR_KEY", "fallback"); got != "fallback" {
		t.Errorf("GetNonEmptyOrDefault = %q, want fallback", got)
	}

	if got := GetBoolOrDefault("UNSET_BOOL_KEY", true); !got {
		t.Error("expected fallback true")
	}
	t.Setenv("TEST_BOOL_KEY", " false ")
	if got := GetBoolOrDefault("TEST_BOOL_KEY", true); got {
		t.Error("expected false")
	}
	t.Setenv("TEST_EMPTY_BOOL_KEY", "")
	if got := GetBoolOrDefault("TEST_EMPTY_BOOL_KEY", true); !got {
		t.Error("expected empty bool env var to fall back to true")
	}

	if got := GetIntOrDefault("UNSET_INT_KEY", 42); got != 42 {
		t.Errorf("got %d, want 42", got)
	}
	t.Setenv("TEST_INT_KEY", " 99 ")
	if got := GetIntOrDefault("TEST_INT_KEY", 42); got != 99 {
		t.Errorf("got %d, want 99", got)
	}
	t.Setenv("TEST_EMPTY_INT_KEY", "  ")
	if got := GetIntOrDefault("TEST_EMPTY_INT_KEY", 42); got != 42 {
		t.Errorf("expected empty int env var to fall back to 42, got %d", got)
	}

	if got := GetDurationOrDefault("UNSET_DUR_KEY", 5*time.Second); got != 5*time.Second {
		t.Errorf("got %v, want 5s", got)
	}
	t.Setenv("TEST_DUR_KEY", " 2m ")
	if got := GetDurationOrDefault("TEST_DUR_KEY", 5*time.Second); got != 2*time.Minute {
		t.Errorf("got %v, want 2m", got)
	}
	t.Setenv("TEST_EMPTY_DUR_KEY", "")
	if got := GetDurationOrDefault("TEST_EMPTY_DUR_KEY", 5*time.Second); got != 5*time.Second {
		t.Errorf("expected empty duration env var to fall back to 5s, got %v", got)
	}
}

func TestErrorReturningHelpersAndNoSecretLeak(t *testing.T) {
	if _, err := Require("UNSET_REQUIRED_KEY"); err == nil {
		t.Fatal("expected error for unset required key")
	}
	t.Setenv("TEST_REQUIRED_KEY", "ok")
	if got, err := Require("TEST_REQUIRED_KEY"); err != nil || got != "ok" {
		t.Fatalf("Require = (%q, %v)", got, err)
	}

	secret := "TOP_SECRET_NOT_AN_INT"
	t.Setenv("TEST_BAD_INT", secret)
	_, err := GetInt("TEST_BAD_INT", 10)
	if err == nil {
		t.Fatal("expected parse error")
	}
	if !strings.Contains(err.Error(), "TEST_BAD_INT") {
		t.Errorf("error should include key name: %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error must not leak raw env var value: %v", err)
	}

	t.Setenv("TEST_I64", "1234567890123")
	if got, i64Err := GetInt64("TEST_I64", 0); i64Err != nil || got != 1234567890123 {
		t.Fatalf("GetInt64 = (%d, %v)", got, i64Err)
	}
	t.Setenv("TEST_F64", "3.14")
	if got, f64Err := GetFloat64("TEST_F64", 0); f64Err != nil || got != 3.14 {
		t.Fatalf("GetFloat64 = (%v, %v)", got, f64Err)
	}

	t.Setenv("TEST_SLICE", " a , b , , c ")
	gotSlice := GetSlice("TEST_SLICE", ",", nil)
	if len(gotSlice) != 3 || gotSlice[0] != "a" || gotSlice[1] != "b" || gotSlice[2] != "c" {
		t.Fatalf("GetSlice = %#v", gotSlice)
	}

	t.Setenv("TEST_PREFIXES", "10.0.0.0/8, 127.0.0.1, ::1")
	prefixes, err := GetPrefixes("TEST_PREFIXES")
	if err != nil || len(prefixes) != 3 {
		t.Fatalf("GetPrefixes = (%v, %v)", prefixes, err)
	}
	t.Setenv("TEST_BAD_PREFIXES", "not-a-cidr")
	if _, err := GetPrefixes("TEST_BAD_PREFIXES"); err == nil {
		t.Fatal("expected error for invalid prefix")
	}
}
