package env

import (
	"errors"
	"math"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const key = "GO_PKG_ENV_TEST"

// setEnv sets key to val for the test; unset is represented by a nil val.
func setEnv(t *testing.T, val *string) {
	t.Helper()
	t.Setenv(key, "") // registers restoration of the original value
	if val == nil {
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Setenv(key, *val)
}

// blank lists the values every getter treats as absent.
var blank = []*string{nil, new(""), new("   "), new("\t\n")}

func TestString(t *testing.T) {
	for _, val := range blank {
		setEnv(t, val)
		if got := String(key, "fb"); got != "fb" {
			t.Errorf("String(%v) = %q, want fallback", val, got)
		}
	}
	for raw, want := range map[string]string{"abc": "abc", "  abc\n": "abc", "a b": "a b", "secret\r\n": "secret"} {
		setEnv(t, new(raw))
		if got := String(key, "fb"); got != want {
			t.Errorf("String(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestRequire(t *testing.T) {
	for _, val := range blank {
		setEnv(t, val)
		got, err := Require(key)
		if !errors.Is(err, ErrNotSet) || got != "" || !strings.Contains(err.Error(), key) {
			t.Errorf("Require(%v) = (%q, %v), want ErrNotSet naming the key", val, got, err)
		}
	}
	setEnv(t, new("  s3cr3t\n"))
	if got, err := Require(key); err != nil || got != "s3cr3t" {
		t.Errorf("Require = (%q, %v), want trimmed s3cr3t", got, err)
	}
}

// typedCase checks a typed getter against valid and invalid raw values.
type typedCase[T comparable] struct {
	name     string
	get      func(string, T) (T, error)
	fallback T
	valid    map[string]T
	invalid  []string
}

func (tc typedCase[T]) run(t *testing.T) {
	t.Helper()
	t.Run(tc.name, func(t *testing.T) {
		for _, val := range blank {
			setEnv(t, val)
			if got, err := tc.get(key, tc.fallback); err != nil || got != tc.fallback {
				t.Errorf("blank %v = (%v, %v), want fallback %v", val, got, err, tc.fallback)
			}
		}
		for raw, want := range tc.valid {
			// Surrounding whitespace, such as a trailing newline from a file, is ignored.
			for _, padded := range []string{raw, " " + raw + "\n", "\t" + raw + "\r\n"} {
				setEnv(t, new(padded))
				if got, err := tc.get(key, tc.fallback); err != nil || got != want {
					t.Errorf("%q = (%v, %v), want %v", padded, got, err, want)
				}
			}
		}
		for _, raw := range tc.invalid {
			setEnv(t, new(raw))
			got, err := tc.get(key, tc.fallback)
			var zero T
			if !errors.Is(err, ErrInvalidValue) || got != zero {
				t.Errorf("%q = (%v, %v), want (zero, ErrInvalidValue)", raw, got, err)
				continue
			}
			if !strings.Contains(err.Error(), key) {
				t.Errorf("%q: error %q does not name the key", raw, err)
			}
			if trimmed := strings.TrimSpace(raw); trimmed != "" && strings.Contains(err.Error(), trimmed) {
				t.Errorf("%q: error %q echoes the value", raw, err)
			}
		}
	})
}

func TestTypedGetters(t *testing.T) {
	typedCase[bool]{
		name: "Bool", get: Bool, fallback: true,
		valid: map[string]bool{
			"1": true, "t": true, "T": true, "TRUE": true, "true": true, "True": true,
			"0": false, "f": false, "F": false, "FALSE": false, "false": false, "False": false,
		},
		invalid: []string{"yes", "no", "on", "off", "tRuE", "2", "SECRET_BOOL"},
	}.run(t)

	typedCase[int]{
		name: "Int", get: Int, fallback: 42,
		valid:   map[string]int{"0": 0, "8080": 8080, "-1": -1, "+7": 7, strconv.Itoa(math.MaxInt): math.MaxInt},
		invalid: []string{"1.5", "0x10", "1_000", "8080abc", "99999999999999999999999", "SECRET_INT"},
	}.run(t)

	typedCase[int64]{
		name: "Int64", get: Int64, fallback: 42,
		valid:   map[string]int64{"9223372036854775807": math.MaxInt64, "-9223372036854775808": math.MinInt64},
		invalid: []string{"9223372036854775808", "1e3", "SECRET_INT64"},
	}.run(t)

	typedCase[float64]{
		name: "Float64", get: Float64, fallback: 0.5,
		valid:   map[string]float64{"1.5": 1.5, "-2": -2, "1e3": 1000},
		invalid: []string{"NaN", "nan", "Inf", "+Inf", "-Inf", "infinity", "1e999", "1,5", "SECRET_FLOAT"},
	}.run(t)

	typedCase[time.Duration]{
		name: "Duration", get: Duration, fallback: time.Second,
		valid:   map[string]time.Duration{"30s": 30 * time.Second, "1h30m": 90 * time.Minute, "-5ms": -5 * time.Millisecond, "0": 0},
		invalid: []string{"30", "5 seconds", "1d", "SECRET_DURATION"},
	}.run(t)
}

func TestStrings(t *testing.T) {
	fallback := []string{"localhost"}
	for _, val := range append(slices.Clone(blank), new(" , ,, ")) {
		setEnv(t, val)
		got := Strings(key, ",", fallback)
		if !slices.Equal(got, fallback) {
			t.Fatalf("Strings(%v) = %v, want fallback", val, got)
		}
		got[0] = "mutated"
		if fallback[0] != "localhost" {
			t.Fatal("changing the returned slice changed the caller's fallback")
		}
	}
	for _, tc := range []struct {
		raw, sep string
		want     []string
	}{
		{"a,b,c", ",", []string{"a", "b", "c"}},
		{" a , ,b,, c \n", ",", []string{"a", "b", "c"}},
		{"a,b", "", []string{"a", "b"}},
		{"a;b,c", ";", []string{"a", "b,c"}},
		{"a :: b", "::", []string{"a", "b"}},
		{"single", ",", []string{"single"}},
	} {
		setEnv(t, new(tc.raw))
		if got := Strings(key, tc.sep, nil); !slices.Equal(got, tc.want) {
			t.Errorf("Strings(%q, sep %q) = %v, want %v", tc.raw, tc.sep, got, tc.want)
		}
	}
}

func TestPrefixes(t *testing.T) {
	fallback := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, val := range append(slices.Clone(blank), new(" , ")) {
		setEnv(t, val)
		got, err := Prefixes(key, fallback)
		if err != nil || !slices.Equal(got, fallback) {
			t.Fatalf("Prefixes(%v) = (%v, %v), want fallback", val, got, err)
		}
		got[0] = netip.Prefix{}
		if !fallback[0].IsValid() {
			t.Fatal("changing the returned slice changed the caller's fallback")
		}
	}

	setEnv(t, new(" 10.1.2.3/8, 127.0.0.1 ,::1,, ::ffff:192.168.1.5/112, fd00::1/8\n"))
	got, err := Prefixes(key, nil)
	want := []string{"10.0.0.0/8", "127.0.0.1/32", "::1/128", "192.168.0.0/16", "fd00::/8"}
	if err != nil || len(got) != len(want) {
		t.Fatalf("Prefixes = (%v, %v), want %v", got, err, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("Prefixes[%d] = %v, want %s", i, got[i], want[i])
		}
	}

	for _, raw := range []string{"10.0.0.0/8,SECRET_CIDR", "10.0.0.0/33", "[::1]", "10.0.0.1:80", "fe80::1%eth0"} {
		setEnv(t, new(raw))
		got, err := Prefixes(key, fallback)
		if !errors.Is(err, ErrInvalidValue) || got != nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("Prefixes(%q) = (%v, %v), want (nil, ErrInvalidValue) without the value", raw, got, err)
		}
	}
}
