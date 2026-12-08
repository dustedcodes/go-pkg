// Package env provides typed environment variable getters with fallback defaults.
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

// GetOrDefault returns the value of a given environment variable
// or the fallback value if the environment variable was not present.
// Note: An explicitly set empty variable (KEY="") returns "".
// Use GetNonEmptyOrDefault when empty strings should also use fallback.
func GetOrDefault(key, fallback string) string {
	if val, ok := os.LookupEnv(key); ok {
		return val
	}
	return fallback
}

// GetNonEmptyOrDefault returns the trimmed value of key, or fallback if key is unset
// or contains only whitespace.
func GetNonEmptyOrDefault(key, fallback string) string {
	if val, ok := os.LookupEnv(key); ok {
		if trimmed := strings.TrimSpace(val); trimmed != "" {
			return trimmed
		}
	}
	return fallback
}

// Require returns the value of key, or an error wrapping ErrNotSet if key is unset or whitespace-only.
func Require(key string) (string, error) {
	val, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(val) == "" {
		return "", fmt.Errorf("%w: %q", ErrNotSet, key)
	}
	return val, nil
}

// GetBool parses the environment variable key as a bool, returning fallback when key is
// unset or whitespace-only. Parse errors wrap ErrInvalidValue and identify key without echoing the raw value.
func GetBool(key string, fallback bool) (bool, error) {
	val, ok := os.LookupEnv(key)
	if !ok {
		return fallback, nil
	}
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fallback, nil
	}
	b, err := strconv.ParseBool(trimmed)
	if err != nil {
		return false, fmt.Errorf("%w: invalid bool for %q", ErrInvalidValue, key)
	}
	return b, nil
}

// GetInt parses the environment variable key as an int, returning fallback when key is
// unset or whitespace-only. Parse errors wrap ErrInvalidValue and identify key without echoing the raw value.
func GetInt(key string, fallback int) (int, error) {
	val, ok := os.LookupEnv(key)
	if !ok {
		return fallback, nil
	}
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fallback, nil
	}
	i, err := strconv.Atoi(trimmed)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid int for %q", ErrInvalidValue, key)
	}
	return i, nil
}

// GetInt64 parses the environment variable key as an int64, returning fallback when key is
// unset or whitespace-only. Parse errors wrap ErrInvalidValue and identify key without echoing the raw value.
func GetInt64(key string, fallback int64) (int64, error) {
	val, ok := os.LookupEnv(key)
	if !ok {
		return fallback, nil
	}
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fallback, nil
	}
	i, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid int64 for %q", ErrInvalidValue, key)
	}
	return i, nil
}

// GetFloat64 parses the environment variable key as a finite float64, returning fallback when key is
// unset or whitespace-only. NaN and +/-Inf are rejected. Parse errors wrap ErrInvalidValue and
// identify key without echoing the raw value.
func GetFloat64(key string, fallback float64) (float64, error) {
	val, ok := os.LookupEnv(key)
	if !ok {
		return fallback, nil
	}
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fallback, nil
	}
	f, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("%w: invalid float64 for %q", ErrInvalidValue, key)
	}
	return f, nil
}

// GetDuration parses the environment variable key as a time.Duration, returning fallback
// when key is unset or whitespace-only. Parse errors wrap ErrInvalidValue and identify key
// without echoing the raw value.
func GetDuration(key string, fallback time.Duration) (time.Duration, error) {
	val, ok := os.LookupEnv(key)
	if !ok {
		return fallback, nil
	}
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil {
		return 0, fmt.Errorf("%w: invalid duration for %q", ErrInvalidValue, key)
	}
	return d, nil
}

// GetSlice splits the environment variable key by sep (default ","), trims whitespace from
// each item, and omits empty entries. Returns fallback if key is unset or contains no non-empty items.
func GetSlice(key, sep string, fallback []string) []string {
	if sep == "" {
		sep = ","
	}
	val, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(val) == "" {
		return fallback
	}
	var out []string
	for part := range strings.SplitSeq(val, sep) {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return fallback
	}
	return out
}

// GetPrefixes parses a comma-separated list of CIDR prefixes (e.g., "10.0.0.0/8") and/or
// bare IP addresses (e.g., "127.0.0.1", "::1") from key. Returns a clone of fallback when key
// is unset or contains no non-empty entries. Parse errors wrap ErrInvalidValue and identify key
// without echoing the raw variable value.
func GetPrefixes(key string, fallback []netip.Prefix) ([]netip.Prefix, error) {
	val, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(val) == "" {
		return slices.Clone(fallback), nil
	}
	var prefixes []netip.Prefix
	for part := range strings.SplitSeq(val, ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		p, err := netutil.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid prefix in %q", ErrInvalidValue, key)
		}
		prefixes = append(prefixes, p)
	}
	if len(prefixes) == 0 {
		return slices.Clone(fallback), nil
	}
	return prefixes, nil
}
