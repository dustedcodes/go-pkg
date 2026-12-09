package rng

import (
	"errors"
	"testing"
)

func TestSentinelErrors(t *testing.T) {
	if _, err := Bytes(-1); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("Bytes(-1) error = %v, want ErrInvalidLength", err)
	}
	if _, err := Hex(-1); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("Hex(-1) error = %v, want ErrInvalidLength", err)
	}
	if _, err := Base64URL(-1); !errors.Is(err, ErrInvalidLength) {
		t.Errorf("Base64URL(-1) error = %v, want ErrInvalidLength", err)
	}
	for _, maxVal := range []int{0, -5} {
		if _, err := Int(maxVal); !errors.Is(err, ErrInvalidMax) {
			t.Errorf("Int(%d) error = %v, want ErrInvalidMax", maxVal, err)
		}
	}
}
