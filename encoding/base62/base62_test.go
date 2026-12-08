package base62

import (
	"math"
	"testing"
)

func areEqual[T comparable](t *testing.T, expected, actual T) {
	t.Helper()
	if expected != actual {
		t.Errorf("Expected: %v, Actual: %v", expected, actual)
	}
}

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
		{math.MaxInt, EncodeToString(math.MaxInt)},
		{math.MinInt, EncodeToString(math.MinInt)},
	}

	for _, tt := range tests {
		enc := EncodeToString(tt.num)
		areEqual(t, tt.want, enc)

		dec, err := Decode(enc)
		if err != nil {
			t.Fatalf("Decode(%q) failed: %v", enc, err)
		}
		areEqual(t, tt.num, dec)
		areEqual(t, tt.num, DecodeToInt(enc))
	}
}

func Test_Decode_InvalidInputs(t *testing.T) {
	for _, bad := range []string{"", "-", "!", "12_3", "٢", "zzzzzzzzzzzzzzzzzzzz"} {
		if _, err := Decode(bad); err == nil {
			t.Errorf("Decode(%q) expected error", bad)
		}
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
		enc := EncodeToString(v)
		v2, err := Decode(enc)
		if err != nil || v2 != v {
			t.Fatalf("round-trip failed: %q -> %d -> %q -> %d (err=%v)", s, v, enc, v2, err)
		}
	})
}

func Test_Int64Uint64AndSentinels(t *testing.T) {
	encI64 := EncodeInt64(-9223372036854775808)
	gotI64, err := DecodeInt64(encI64)
	if err != nil || gotI64 != -9223372036854775808 {
		t.Fatalf("DecodeInt64(%q) = (%d, %v)", encI64, gotI64, err)
	}
	encU64 := EncodeUint64(18446744073709551615)
	gotU64, err := DecodeUint64(encU64)
	if err != nil || gotU64 != 18446744073709551615 {
		t.Fatalf("DecodeUint64(%q) = (%d, %v)", encU64, gotU64, err)
	}
}
