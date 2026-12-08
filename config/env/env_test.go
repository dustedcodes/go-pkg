package env

import (
	"errors"
	"net/netip"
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

	if got, err := GetBool("UNSET_BOOL_KEY", true); err != nil || !got {
		t.Errorf("GetBool unset = (%v, %v), want (true, nil)", got, err)
	}
	t.Setenv("TEST_BOOL_KEY", " false ")
	if got, err := GetBool("TEST_BOOL_KEY", true); err != nil || got {
		t.Errorf("GetBool = (%v, %v), want (false, nil)", got, err)
	}
	t.Setenv("TEST_EMPTY_BOOL_KEY", "")
	if got, err := GetBool("TEST_EMPTY_BOOL_KEY", true); err != nil || !got {
		t.Errorf("GetBool empty = (%v, %v), want (true, nil)", got, err)
	}

	if got, err := GetInt("UNSET_INT_KEY", 42); err != nil || got != 42 {
		t.Errorf("GetInt unset = (%d, %v), want (42, nil)", got, err)
	}
	t.Setenv("TEST_INT_KEY", " 99 ")
	if got, err := GetInt("TEST_INT_KEY", 42); err != nil || got != 99 {
		t.Errorf("GetInt = (%d, %v), want (99, nil)", got, err)
	}
	t.Setenv("TEST_EMPTY_INT_KEY", "  ")
	if got, err := GetInt("TEST_EMPTY_INT_KEY", 42); err != nil || got != 42 {
		t.Errorf("GetInt empty = (%d, %v), want (42, nil)", got, err)
	}

	if got, err := GetDuration("UNSET_DUR_KEY", 5*time.Second); err != nil || got != 5*time.Second {
		t.Errorf("GetDuration unset = (%v, %v), want (5s, nil)", got, err)
	}
	t.Setenv("TEST_DUR_KEY", " 2m ")
	if got, err := GetDuration("TEST_DUR_KEY", 5*time.Second); err != nil || got != 2*time.Minute {
		t.Errorf("GetDuration = (%v, %v), want (2m, nil)", got, err)
	}
	t.Setenv("TEST_EMPTY_DUR_KEY", "")
	if got, err := GetDuration("TEST_EMPTY_DUR_KEY", 5*time.Second); err != nil || got != 5*time.Second {
		t.Errorf("GetDuration empty = (%v, %v), want (5s, nil)", got, err)
	}
}

func TestErrorReturningHelpersAndNoSecretLeak(t *testing.T) {
	if _, err := Require("UNSET_REQUIRED_KEY"); !errors.Is(err, ErrNotSet) {
		t.Fatalf("unset Require err = %v, want ErrNotSet", err)
	}
	t.Setenv("TEST_REQUIRED_KEY", "ok")
	if got, err := Require("TEST_REQUIRED_KEY"); err != nil || got != "ok" {
		t.Fatalf("Require = (%q, %v)", got, err)
	}

	secret := "TOP_SECRET_NOT_AN_INT"
	t.Setenv("TEST_BAD_INT", secret)
	_, err := GetInt("TEST_BAD_INT", 10)
	if !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("GetInt bad value err = %v, want ErrInvalidValue", err)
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
	for _, nonFinite := range []string{"NaN", "Inf", "-Inf", "+Inf"} {
		t.Setenv("TEST_F64_NONFINITE", nonFinite)
		if _, nfErr := GetFloat64("TEST_F64_NONFINITE", 1.0); !errors.Is(nfErr, ErrInvalidValue) {
			t.Errorf("GetFloat64(%q) err = %v, want ErrInvalidValue", nonFinite, nfErr)
		}
	}

	t.Setenv("TEST_SLICE", " a , b , , c ")
	gotSlice := GetSlice("TEST_SLICE", ",", nil)
	if len(gotSlice) != 3 || gotSlice[0] != "a" || gotSlice[1] != "b" || gotSlice[2] != "c" {
		t.Fatalf("GetSlice = %#v", gotSlice)
	}

	fallbackPrefixes := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	if gotFallback, fbErr := GetPrefixes("UNSET_PREFIXES_KEY", fallbackPrefixes); fbErr != nil || len(gotFallback) != 1 || gotFallback[0] != fallbackPrefixes[0] {
		t.Fatalf("GetPrefixes fallback = (%v, %v)", gotFallback, fbErr)
	}

	t.Setenv("TEST_PREFIXES", "10.0.0.0/8, 127.0.0.1, ::1")
	prefixes, err := GetPrefixes("TEST_PREFIXES", nil)
	if err != nil || len(prefixes) != 3 {
		t.Fatalf("GetPrefixes = (%v, %v)", prefixes, err)
	}
	t.Setenv("TEST_BAD_PREFIXES", "SECRET_BAD_CIDR_VALUE")
	_, badPrefErr := GetPrefixes("TEST_BAD_PREFIXES", nil)
	if !errors.Is(badPrefErr, ErrInvalidValue) {
		t.Fatalf("GetPrefixes bad value err = %v, want ErrInvalidValue", badPrefErr)
	}
	if strings.Contains(badPrefErr.Error(), "SECRET_BAD_CIDR_VALUE") {
		t.Errorf("GetPrefixes error leaked raw env var value: %v", badPrefErr)
	}
}
