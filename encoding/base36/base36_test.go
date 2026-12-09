package base36

import (
	"errors"
	"strings"
	"testing"
)

func areEqual[T comparable](t *testing.T, expected, actual T) {
	t.Helper()
	if expected != actual {
		t.Errorf("Expected: %v, Actual: %v", expected, actual)
	}
}

func Test_EncodeToString(t *testing.T) {
	tests := []struct {
		num  int
		want string
	}{
		{0, "0"},
		{10, "A"},
		{35, "Z"},
		{36, "10"},
		{64, "1S"},
		{1000, "RS"},
		{-1000, "-RS"},
	}
	for _, tt := range tests {
		areEqual(t, tt.want, Encode(tt.num))
	}
}

func Test_Decode(t *testing.T) {
	tests := []struct {
		input string
		want  int
	}{
		{"0", 0},
		{"RS", 1000},
		{"rs", 1000},
		{"1S", 64},
		{"1s", 64},
		{"-RS", -1000},
	}
	for _, tt := range tests {
		got, err := Decode(tt.input)
		if err != nil {
			t.Errorf("Decode(%q) unexpected error: %v", tt.input, err)
		}
		areEqual(t, tt.want, got)
	}

	for _, bad := range []struct {
		input string
		want  error
	}{
		{"", ErrEmptyInput},
		{"+10", ErrInvalidInput},
		{"!", ErrInvalidInput},
		{"s3cr3t!value", ErrInvalidInput},
		{"٢", ErrInvalidInput},
		{"ZZZZZZZZZZZZZZZZZZZZ", ErrOverflow},
	} {
		_, err := Decode(bad.input)
		if !errors.Is(err, bad.want) {
			t.Errorf("Decode(%q) err = %v, want %v", bad.input, err, bad.want)
		}
		if bad.input != "" && strings.Contains(err.Error(), bad.input) {
			t.Errorf("Decode(%q) error echoed raw input: %v", bad.input, err)
		}
	}

	// 64-bit variants.
	encI64 := EncodeInt64(-9223372036854775807)
	gotI64, err := DecodeInt64(encI64)
	if err != nil || gotI64 != -9223372036854775807 {
		t.Fatalf("DecodeInt64(%q) = (%d, %v)", encI64, gotI64, err)
	}
	encU64 := EncodeUint64(18446744073709551615)
	gotU64, err := DecodeUint64(encU64)
	if err != nil || gotU64 != 18446744073709551615 {
		t.Fatalf("DecodeUint64(%q) = (%d, %v)", encU64, gotU64, err)
	}
}

func FuzzDecode(f *testing.F) {
	for _, seed := range []string{"", "0", "-0", "1", "-1", "+1", "RS", "rs", "-RS", "ZZZZZZZZZZZZZZZZZZZZ", "bad!"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, err := Decode(s)
		if err != nil {
			if !errors.Is(err, ErrEmptyInput) && !errors.Is(err, ErrInvalidInput) && !errors.Is(err, ErrOverflow) {
				t.Fatalf("Decode(%q) unexpected error: %v", s, err)
			}
		} else {
			enc := Encode(v)
			v2, err2 := Decode(enc)
			if err2 != nil || v2 != v {
				t.Fatalf("round-trip failed: %q -> %d -> %q -> %d (err=%v)", s, v, enc, v2, err2)
			}
		}
		_, _ = DecodeInt64(s)
		_, _ = DecodeUint64(s)
	})
}
