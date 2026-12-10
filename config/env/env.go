// Package env provides typed environment variable getters with fallback defaults.
//
// Every getter trims surrounding whitespace (including the trailing newline that values
// read from files often carry) and treats an unset, empty, or whitespace-only variable
// as absent. Use os.LookupEnv for raw access.
package env

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dustedcodes/go-pkg/internal/netutil"
)

var (
	// ErrNotSet is returned by Require when an environment variable is unset or whitespace-only.
	ErrNotSet = errors.New("env: required environment variable is not set")
	// ErrInvalidValue is returned when an environment variable cannot be parsed into the target type.
	ErrInvalidValue = errors.New("env: invalid value")
)

// lookup returns the trimmed value of key and whether it is set to something other than
// whitespace.
func lookup(key string) (string, bool) {
	val, _ := os.LookupEnv(key)
	val = strings.TrimSpace(val)
	return val, val != ""
}

// String returns the trimmed value of key, or fallback if key is unset, empty, or
// whitespace-only.
func String(key, fallback string) string {
	if val, ok := lookup(key); ok {
		return val
	}
	return fallback
}

// Require returns the trimmed value of key, or an error wrapping ErrNotSet if key is
// unset, empty, or whitespace-only.
func Require(key string) (string, error) {
	if val, ok := lookup(key); ok {
		return val, nil
	}
	return "", fmt.Errorf("%w: %q", ErrNotSet, key)
}

// parse returns fallback if key is unset or blank, and otherwise the trimmed value parsed
// with p. Parse errors wrap ErrInvalidValue and identify key without echoing the value.
func parse[T any](key string, fallback T, typeName string, p func(string) (T, error)) (T, error) {
	val, ok := lookup(key)
	if !ok {
		return fallback, nil
	}
	v, err := p(val)
	if err != nil {
		var zero T
		return zero, fmt.Errorf("%w: invalid %s for %q", ErrInvalidValue, typeName, key)
	}
	return v, nil
}

// Bool parses key with strconv.ParseBool (1, t, T, TRUE, true, True, 0, f, F, FALSE, false,
// False; not "yes" or "on"), returning fallback when key is unset or blank. Parse errors wrap
// ErrInvalidValue and identify key without echoing the raw value.
func Bool(key string, fallback bool) (bool, error) {
	return parse(key, fallback, "bool", strconv.ParseBool)
}

// Int parses key as a base-10 int, returning fallback when key is unset or blank. Parse
// errors (including overflow) wrap ErrInvalidValue and identify key without echoing the
// raw value.
func Int(key string, fallback int) (int, error) {
	return parse(key, fallback, "int", strconv.Atoi)
}

// Int64 parses key as a base-10 int64, returning fallback when key is unset or blank. Parse
// errors (including overflow) wrap ErrInvalidValue and identify key without echoing the raw
// value.
func Int64(key string, fallback int64) (int64, error) {
	return parse(key, fallback, "int64", func(s string) (int64, error) {
		return strconv.ParseInt(s, 10, 64)
	})
}

// Float64 parses key as a finite float64, returning fallback when key is unset or blank.
// NaN, ±Inf, and out-of-range values are rejected. Parse errors wrap ErrInvalidValue and
// identify key without echoing the raw value.
func Float64(key string, fallback float64) (float64, error) {
	return parse(key, fallback, "float64", func(s string) (float64, error) {
		f, err := strconv.ParseFloat(s, 64)
		if err == nil && (math.IsNaN(f) || math.IsInf(f, 0)) {
			err = ErrInvalidValue
		}
		return f, err
	})
}

// Duration parses key with time.ParseDuration (e.g. "30s", "1h30m"), returning fallback
// when key is unset or blank. Parse errors wrap ErrInvalidValue and identify key without
// echoing the raw value.
func Duration(key string, fallback time.Duration) (time.Duration, error) {
	return parse(key, fallback, "duration", time.ParseDuration)
}

// Strings splits the value of key by sep, trims whitespace from each item, and omits empty
// items. An empty sep means ",". Returns a copy of fallback if key is unset or contains no
// non-empty items; the result never shares memory with fallback.
func Strings(key, sep string, fallback []string) []string {
	if sep == "" {
		sep = ","
	}
	val, _ := lookup(key)
	var out []string
	for part := range strings.SplitSeq(val, sep) {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return slices.Clone(fallback)
	}
	return out
}

// Prefixes parses a comma-separated list of CIDR prefixes (e.g., "10.0.0.0/8") and/or
// bare IP addresses (e.g., "127.0.0.1", "::1") from key into normalized netip.Prefix values
// (host bits masked, bare IPs converted to /32 or /128, and IPv4-mapped IPv6 prefixes unmapped
// to native IPv4). Returns a copy of fallback when key is unset or contains no non-empty entries.
// Parse errors wrap ErrInvalidValue and identify key without echoing the raw variable value.
func Prefixes(key string, fallback []netip.Prefix) ([]netip.Prefix, error) {
	parts := Strings(key, ",", nil)
	if len(parts) == 0 {
		return slices.Clone(fallback), nil
	}
	prefixes := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		p, err := netutil.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid prefix in %q", ErrInvalidValue, key)
		}
		prefixes = append(prefixes, p)
	}
	return prefixes, nil
}
