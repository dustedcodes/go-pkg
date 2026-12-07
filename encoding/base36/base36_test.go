package base36

import (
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
		areEqual(t, tt.want, EncodeToString(tt.num))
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
		areEqual(t, tt.want, DecodeToInt(tt.input))
	}

	for _, bad := range []string{"", "!", "٢", "ZZZZZZZZZZZZZZZZZZZZ"} {
		if _, err := Decode(bad); err == nil {
			t.Errorf("Decode(%q) expected error", bad)
		}
	}
}
