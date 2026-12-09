package base36

import (
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/dustedcodes/go-pkg/testing/assert"
)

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
		assert.Equal(t, tt.want, Encode(tt.num))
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
		assert.NoError(t, err)
		assert.Equal(t, tt.want, got)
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
		assert.ErrorIs(t, err, bad.want)
		if bad.input != "" && strings.Contains(err.Error(), bad.input) {
			t.Errorf("Decode(%q) error echoed raw input: %v", bad.input, err)
		}
		_, err64 := DecodeInt64(bad.input)
		assert.ErrorIs(t, err64, bad.want)
	}

	for _, bad := range []struct {
		input string
		want  error
	}{
		{"", ErrEmptyInput},
		{"-1", ErrInvalidInput},
		{"+1", ErrInvalidInput},
		{"bad!", ErrInvalidInput},
		{"ZZZZZZZZZZZZZZZZZZZZ", ErrOverflow},
	} {
		_, err := DecodeUint64(bad.input)
		assert.ErrorIs(t, err, bad.want)
	}

	// 64-bit variants.
	encI64 := EncodeInt64(math.MinInt64)
	gotI64, err := DecodeInt64(encI64)
	assert.NoError(t, err)
	assert.Equal(t, int64(math.MinInt64), gotI64)

	assert.Equal(t, "0", EncodeUint64(0))
	gotU0, err := DecodeUint64("0")
	assert.NoError(t, err)
	assert.Equal(t, uint64(0), gotU0)

	encU64 := EncodeUint64(math.MaxUint64)
	gotU64, err := DecodeUint64(encU64)
	assert.NoError(t, err)
	assert.Equal(t, uint64(math.MaxUint64), gotU64)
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
