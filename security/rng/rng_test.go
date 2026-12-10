package rng

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
)

func TestBytes(t *testing.T) {
	for _, n := range []int{0, 1, 16, 64} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			b, err := Bytes(n)
			if err != nil {
				t.Fatalf("Bytes(%d) failed: %v", n, err)
			}
			if len(b) != n {
				t.Fatalf("len(Bytes(%d)) = %d", n, len(b))
			}
		})
	}
}

func TestBytesDiffer(t *testing.T) {
	a, errA := Bytes(32)
	b, errB := Bytes(32)
	if errA != nil || errB != nil {
		t.Fatalf("Bytes(32) failed: %v, %v", errA, errB)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two Bytes(32) results are equal; random source is not random")
	}
}

func TestHex(t *testing.T) {
	for _, n := range []int{0, 1, 16} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			s, err := Hex(n)
			if err != nil {
				t.Fatalf("Hex(%d) failed: %v", n, err)
			}
			if len(s) != 2*n || s != strings.ToLower(s) {
				t.Fatalf("Hex(%d) = %q, want %d lowercase hex characters", n, s, 2*n)
			}
			if b, err := hex.DecodeString(s); err != nil || len(b) != n {
				t.Fatalf("Hex(%d) = %q does not decode to %d bytes: %v", n, s, n, err)
			}
		})
	}
}

func TestBase64URL(t *testing.T) {
	for _, n := range []int{0, 1, 2, 3, 16, 32} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			s, err := Base64URL(n)
			if err != nil {
				t.Fatalf("Base64URL(%d) failed: %v", n, err)
			}
			if want := base64.RawURLEncoding.EncodedLen(n); len(s) != want {
				t.Fatalf("len(Base64URL(%d)) = %d, want %d", n, len(s), want)
			}
			if strings.ContainsAny(s, "=+/") {
				t.Fatalf("Base64URL(%d) = %q contains padding or non-URL-safe characters", n, s)
			}
			if b, err := base64.RawURLEncoding.Strict().DecodeString(s); err != nil || len(b) != n {
				t.Fatalf("Base64URL(%d) = %q does not strictly decode to %d bytes: %v", n, s, n, err)
			}
		})
	}
}

func TestInvalidLength(t *testing.T) {
	for _, n := range []int{-1, math.MinInt} {
		if b, err := Bytes(n); !errors.Is(err, ErrInvalidLength) || b != nil {
			t.Errorf("Bytes(%d) = (%v, %v), want (nil, ErrInvalidLength)", n, b, err)
		}
		if s, err := Hex(n); !errors.Is(err, ErrInvalidLength) || s != "" {
			t.Errorf("Hex(%d) = (%q, %v), want (\"\", ErrInvalidLength)", n, s, err)
		}
		if s, err := Base64URL(n); !errors.Is(err, ErrInvalidLength) || s != "" {
			t.Errorf("Base64URL(%d) = (%q, %v), want (\"\", ErrInvalidLength)", n, s, err)
		}
	}
}

func TestIntN(t *testing.T) {
	for _, n := range []int{1, 2, 7, 1 << 40, math.MaxInt} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			for range 100 {
				v, err := IntN(n)
				if err != nil {
					t.Fatalf("IntN(%d) failed: %v", n, err)
				}
				if v < 0 || v >= n {
					t.Fatalf("IntN(%d) = %d, out of range [0, %d)", n, v, n)
				}
			}
		})
	}
}

func TestIntNInvalidBound(t *testing.T) {
	for _, n := range []int{0, -1, math.MinInt} {
		if v, err := IntN(n); !errors.Is(err, ErrInvalidBound) || v != 0 {
			t.Errorf("IntN(%d) = (%d, %v), want (0, ErrInvalidBound)", n, v, err)
		}
	}
}

// TestIntNCoversRange guards against off-by-one errors: every value in [0, n) must be
// produced. Missing one of 6 values in 2000 draws has probability ~6·(5/6)^2000 ≈ 0.
func TestIntNCoversRange(t *testing.T) {
	const n = 6
	var seen [n]int
	for range 2000 {
		v, err := IntN(n)
		if err != nil {
			t.Fatalf("IntN(%d) failed: %v", n, err)
		}
		seen[v]++
	}
	for v, count := range seen {
		if count == 0 {
			t.Fatalf("IntN(%d) never produced %d in 2000 draws: %v", n, v, seen)
		}
	}
}

func TestConcurrent(t *testing.T) {
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 100 {
				if _, err := Base64URL(16); err != nil {
					t.Errorf("Base64URL failed: %v", err)
					return
				}
				if _, err := IntN(1000); err != nil {
					t.Errorf("IntN failed: %v", err)
					return
				}
			}
		})
	}
	wg.Wait()
}
