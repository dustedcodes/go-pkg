package env

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestGetters(t *testing.T) {
	if got := String("UNSET_TEST_KEY", "fallback"); got != "fallback" {
		t.Errorf("got %q, want fallback", got)
	}
	t.Setenv("TEST_STR_KEY", "value")
	if got := String("TEST_STR_KEY", "fallback"); got != "value" {
		t.Errorf("got %q, want value", got)
	}
	t.Setenv("TEST_EXPLICIT_EMPTY_STR", "")
	if got := String("TEST_EXPLICIT_EMPTY_STR", "fallback"); got != "" {
		t.Errorf("String(explicit empty) = %q, want \"\"", got)
	}
	t.Setenv("TEST_EMPTY_STR_KEY", "   ")
	if got := TrimmedString("TEST_EMPTY_STR_KEY", "fallback"); got != "fallback" {
		t.Errorf("TrimmedString = %q, want fallback", got)
	}
	t.Setenv("TEST_TRIMMED_STR_KEY", "  hello  ")
	if got := TrimmedString("TEST_TRIMMED_STR_KEY", "fallback"); got != "hello" {
		t.Errorf("TrimmedString = %q, want hello", got)
	}

	if got, err := Bool("UNSET_BOOL_KEY", true); err != nil || !got {
		t.Errorf("Bool unset = (%v, %v), want (true, nil)", got, err)
	}
	t.Setenv("TEST_BOOL_KEY", " false ")
	if got, err := Bool("TEST_BOOL_KEY", true); err != nil || got {
		t.Errorf("Bool = (%v, %v), want (false, nil)", got, err)
	}
	t.Setenv("TEST_EMPTY_BOOL_KEY", "")
	if got, err := Bool("TEST_EMPTY_BOOL_KEY", true); err != nil || !got {
		t.Errorf("Bool empty = (%v, %v), want (true, nil)", got, err)
	}

	if got, err := Int("UNSET_INT_KEY", 42); err != nil || got != 42 {
		t.Errorf("Int unset = (%d, %v), want (42, nil)", got, err)
	}
	t.Setenv("TEST_INT_KEY", " 99 ")
	if got, err := Int("TEST_INT_KEY", 42); err != nil || got != 99 {
		t.Errorf("Int = (%d, %v), want (99, nil)", got, err)
	}
	t.Setenv("TEST_EMPTY_INT_KEY", "  ")
	if got, err := Int("TEST_EMPTY_INT_KEY", 42); err != nil || got != 42 {
		t.Errorf("Int empty = (%d, %v), want (42, nil)", got, err)
	}

	if got, err := Duration("UNSET_DUR_KEY", 5*time.Second); err != nil || got != 5*time.Second {
		t.Errorf("Duration unset = (%v, %v), want (5s, nil)", got, err)
	}
	t.Setenv("TEST_DUR_KEY", " 2m ")
	if got, err := Duration("TEST_DUR_KEY", 5*time.Second); err != nil || got != 2*time.Minute {
		t.Errorf("Duration = (%v, %v), want (2m, nil)", got, err)
	}
	t.Setenv("TEST_EMPTY_DUR_KEY", "")
	if got, err := Duration("TEST_EMPTY_DUR_KEY", 5*time.Second); err != nil || got != 5*time.Second {
		t.Errorf("Duration empty = (%v, %v), want (5s, nil)", got, err)
	}
}

func TestErrorReturningHelpersAndNoSecretLeak(t *testing.T) {
	if _, err := Require("UNSET_REQUIRED_KEY"); !errors.Is(err, ErrNotSet) {
		t.Fatalf("unset Require err = %v, want ErrNotSet", err)
	}
	t.Setenv("TEST_BLANK_REQUIRED_KEY", "   ")
	if _, err := Require("TEST_BLANK_REQUIRED_KEY"); !errors.Is(err, ErrNotSet) {
		t.Fatalf("blank Require err = %v, want ErrNotSet", err)
	}
	t.Setenv("TEST_REQUIRED_KEY", "ok")
	if got, err := Require("TEST_REQUIRED_KEY"); err != nil || got != "ok" {
		t.Fatalf("Require = (%q, %v)", got, err)
	}

	t.Setenv("TEST_BAD_BOOL", "SECRET_BOOL")
	if _, err := Bool("TEST_BAD_BOOL", false); !errors.Is(err, ErrInvalidValue) || strings.Contains(err.Error(), "SECRET_BOOL") {
		t.Errorf("Bool bad value err = %v, want ErrInvalidValue without secret", err)
	}
	t.Setenv("TEST_BAD_DUR", "SECRET_DUR")
	if _, err := Duration("TEST_BAD_DUR", time.Second); !errors.Is(err, ErrInvalidValue) || strings.Contains(err.Error(), "SECRET_DUR") {
		t.Errorf("Duration bad value err = %v, want ErrInvalidValue without secret", err)
	}
	if got, err := Int64("UNSET_I64_KEY", 7); err != nil || got != 7 {
		t.Errorf("Int64 unset = (%d, %v), want (7, nil)", got, err)
	}
	t.Setenv("TEST_BAD_I64", "SECRET_I64")
	if _, err := Int64("TEST_BAD_I64", 0); !errors.Is(err, ErrInvalidValue) || strings.Contains(err.Error(), "SECRET_I64") {
		t.Errorf("Int64 bad value err = %v, want ErrInvalidValue without secret", err)
	}
	if got, err := Float64("UNSET_F64_KEY", 2.5); err != nil || got != 2.5 {
		t.Errorf("Float64 unset = (%v, %v), want (2.5, nil)", got, err)
	}
	t.Setenv("TEST_BAD_F64", "SECRET_F64")
	if _, err := Float64("TEST_BAD_F64", 0); !errors.Is(err, ErrInvalidValue) || strings.Contains(err.Error(), "SECRET_F64") {
		t.Errorf("Float64 bad value err = %v, want ErrInvalidValue without secret", err)
	}

	secret := "TOP_SECRET_NOT_AN_INT"
	t.Setenv("TEST_BAD_INT", secret)
	_, err := Int("TEST_BAD_INT", 10)
	if !errors.Is(err, ErrInvalidValue) {
		t.Fatalf("Int bad value err = %v, want ErrInvalidValue", err)
	}
	if !strings.Contains(err.Error(), "TEST_BAD_INT") {
		t.Errorf("error should include key name: %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error must not leak raw env var value: %v", err)
	}

	t.Setenv("TEST_I64", "1234567890123")
	if got, i64Err := Int64("TEST_I64", 0); i64Err != nil || got != 1234567890123 {
		t.Fatalf("Int64 = (%d, %v)", got, i64Err)
	}
	t.Setenv("TEST_F64", "3.14")
	if got, f64Err := Float64("TEST_F64", 0); f64Err != nil || got != 3.14 {
		t.Fatalf("Float64 = (%v, %v)", got, f64Err)
	}
	for _, nonFinite := range []string{"NaN", "Inf", "-Inf", "+Inf"} {
		t.Setenv("TEST_F64_NONFINITE", nonFinite)
		if _, nfErr := Float64("TEST_F64_NONFINITE", 1.0); !errors.Is(nfErr, ErrInvalidValue) {
			t.Errorf("Float64(%q) err = %v, want ErrInvalidValue", nonFinite, nfErr)
		}
	}

	t.Setenv("TEST_SLICE", " a , b , , c ")
	gotSlice := Strings("TEST_SLICE", "", nil)
	if len(gotSlice) != 3 || gotSlice[0] != "a" || gotSlice[1] != "b" || gotSlice[2] != "c" {
		t.Fatalf("Strings(default sep) = %#v", gotSlice)
	}
	t.Setenv("TEST_SLICE_PIPE", " x | y ")
	gotPipe := Strings("TEST_SLICE_PIPE", "|", nil)
	if len(gotPipe) != 2 || gotPipe[0] != "x" || gotPipe[1] != "y" {
		t.Fatalf("Strings(custom sep) = %#v", gotPipe)
	}

	fallbackStrings := []string{"default"}
	gotFallbackStrings := Strings("UNSET_STRINGS_KEY", ",", fallbackStrings)
	gotFallbackStrings[0] = "mutated"
	if fallbackStrings[0] != "default" {
		t.Fatalf("Strings fallback slice was mutated: %#v", fallbackStrings)
	}
	t.Setenv("TEST_EMPTY_ITEMS", " , , ")
	gotEmptyFallback := Strings("TEST_EMPTY_ITEMS", ",", fallbackStrings)
	gotEmptyFallback[0] = "mutated"
	if fallbackStrings[0] != "default" {
		t.Fatalf("Strings empty-items fallback slice was mutated: %#v", fallbackStrings)
	}

	fallbackPrefixes := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	if gotFallback, fbErr := Prefixes("UNSET_PREFIXES_KEY", fallbackPrefixes); fbErr != nil || len(gotFallback) != 1 || gotFallback[0] != fallbackPrefixes[0] {
		t.Fatalf("Prefixes fallback = (%v, %v)", gotFallback, fbErr)
	}

	t.Setenv("TEST_PREFIXES", "10.0.0.0/8, 127.0.0.1, ::1")
	prefixes, err := Prefixes("TEST_PREFIXES", nil)
	if err != nil || len(prefixes) != 3 {
		t.Fatalf("Prefixes = (%v, %v)", prefixes, err)
	}
	t.Setenv("TEST_BAD_PREFIXES", "SECRET_BAD_CIDR_VALUE")
	_, badPrefErr := Prefixes("TEST_BAD_PREFIXES", nil)
	if !errors.Is(badPrefErr, ErrInvalidValue) {
		t.Fatalf("Prefixes bad value err = %v, want ErrInvalidValue", badPrefErr)
	}
	if strings.Contains(badPrefErr.Error(), "SECRET_BAD_CIDR_VALUE") {
		t.Errorf("Prefixes error leaked raw env var value: %v", badPrefErr)
	}
}
