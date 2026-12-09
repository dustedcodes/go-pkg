package base62

import (
	"math"
	"strings"
	"testing"

	"github.com/dustedcodes/go-pkg/testing/assert"
)

func Test_EncodeAndDecode(t *testing.T) {
	tests := []struct {
		num  int
		want string
	}{
		{0, "0"},
		{10, "A"},
		{35, "Z"},
		{36, "a"},
		{61, "z"},
		{64, "12"},
		{1000, "G8"},
		{-1000, "-G8"},
	}

	for _, tt := range tests {
		enc := Encode(tt.num)
		assert.Equal(t, tt.want, enc)

		dec, err := Decode(enc)
		assert.NoError(t, err)
		assert.Equal(t, tt.num, dec)
	}

	for _, boundary := range []int{math.MaxInt, math.MinInt} {
		dec, err := Decode(Encode(boundary))
		assert.NoError(t, err)
		assert.Equal(t, boundary, dec)
	}
}

func Test_Decode_InvalidInputsAndSentinels(t *testing.T) {
	cases := []struct {
		input string
		want  error
	}{
		{"", ErrEmptyInput},
		{"-", ErrInvalidInput},
		{"+10", ErrInvalidInput},
		{"!", ErrInvalidInput},
		{"s3cr3t_bad", ErrInvalidInput},
		{"٢", ErrInvalidInput},
		{"zzzzzzzzzzzzzzzzzzzz", ErrOverflow},
		{"-zzzzzzzzzzzzzzzzzzzz", ErrOverflow},
	}
	for _, tc := range cases {
		_, err := Decode(tc.input)
		assert.ErrorIs(t, err, tc.want)
		if tc.input != "" && strings.Contains(err.Error(), tc.input) {
			t.Errorf("Decode(%q) error echoed raw input: %v", tc.input, err)
		}
		_, err64 := DecodeInt64(tc.input)
		assert.ErrorIs(t, err64, tc.want)
	}

	for _, tc := range []struct {
		input string
		want  error
	}{
		{"", ErrEmptyInput},
		{"-1", ErrInvalidInput},
		{"+1", ErrInvalidInput},
		{"bad!", ErrInvalidInput},
		{"zzzzzzzzzzzzzzzzzzzz", ErrOverflow},
	} {
		_, err := DecodeUint64(tc.input)
		assert.ErrorIs(t, err, tc.want)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add("0")
	f.Add("G8")
	f.Add("-G8")
	f.Add("zzzzzzzzzzzzzzzzzzzz")
	f.Add("")
	f.Add("invalid!")

	f.Fuzz(func(t *testing.T, s string) {
		v, err := Decode(s)
		if err != nil {
			return
		}
		enc := Encode(v)
		v2, err := Decode(enc)
		if err != nil || v2 != v {
			t.Fatalf("round-trip failed: %q -> %d -> %q -> %d (err=%v)", s, v, enc, v2, err)
		}
	})
}

func Test_Int64Uint64AndSentinels(t *testing.T) {
	encI64 := EncodeInt64(math.MinInt64)
	gotI64, err := DecodeInt64(encI64)
	assert.NoError(t, err)
	assert.Equal(t, int64(math.MinInt64), gotI64)

	assert.Equal(t, "0", EncodeUint64(0))
	gotZero, err := DecodeUint64("0")
	assert.NoError(t, err)
	assert.Equal(t, uint64(0), gotZero)

	encU64 := EncodeUint64(math.MaxUint64)
	gotU64, err := DecodeUint64(encU64)
	assert.NoError(t, err)
	assert.Equal(t, uint64(math.MaxUint64), gotU64)
}
