// Package env provides typed environment variable getters with fallback defaults.
package env

import (
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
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

// Require returns the value of key, or an error if key is unset or whitespace-only.
func Require(key string) (string, error) {
	val, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(val) == "" {
		return "", fmt.Errorf("env: required environment variable %q is not set", key)
	}
	return val, nil
}

// GetBool parses the environment variable key as a bool, returning fallback when key is
// unset or whitespace-only. Unlike GetBoolOrDefault, it returns an error instead of panicking
// and does not echo the raw variable value in the error message.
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
		return false, fmt.Errorf("env: invalid bool for %q", key)
	}
	return b, nil
}

// GetBoolOrDefault returns the bool value of key, or fallback if key is unset or whitespace-only.
// If key is set to a non-empty value that cannot be parsed as a bool, it panics with the key name
// (without echoing the raw value). Prefer GetBool for error handling without panics.
func GetBoolOrDefault(key string, fallback bool) bool {
	b, err := GetBool(key, fallback)
	if err != nil {
		panic(err)
	}
	return b
}

// GetInt parses the environment variable key as an int, returning fallback when key is
// unset or whitespace-only.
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
		return 0, fmt.Errorf("env: invalid int for %q", key)
	}
	return i, nil
}

// GetIntOrDefault returns the int value of key, or fallback if key is unset or whitespace-only.
// If key is set to a non-empty value that cannot be parsed as an int, it panics with the key name
// (without echoing the raw value). Prefer GetInt for error handling without panics.
func GetIntOrDefault(key string, fallback int) int {
	i, err := GetInt(key, fallback)
	if err != nil {
		panic(err)
	}
	return i
}

// GetInt64 parses the environment variable key as an int64, returning fallback when key is
// unset or whitespace-only.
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
		return 0, fmt.Errorf("env: invalid int64 for %q", key)
	}
	return i, nil
}

// GetFloat64 parses the environment variable key as a float64, returning fallback when key is
// unset or whitespace-only.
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
	if err != nil {
		return 0, fmt.Errorf("env: invalid float64 for %q", key)
	}
	return f, nil
}

// GetDuration parses the environment variable key as a time.Duration, returning fallback
// when key is unset or whitespace-only.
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
		return 0, fmt.Errorf("env: invalid duration for %q", key)
	}
	return d, nil
}

// GetDurationOrDefault returns the time.Duration value of key, or fallback if key is unset
// or whitespace-only. If key is set to a non-empty unparseable value, it panics with the key name
// (without echoing the raw value). Prefer GetDuration for error handling without panics.
func GetDurationOrDefault(key string, fallback time.Duration) time.Duration {
	d, err := GetDuration(key, fallback)
	if err != nil {
		panic(err)
	}
	return d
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
// bare IP addresses (e.g., "127.0.0.1", "::1") from key. Returns nil, nil when key is unset
// or whitespace-only.
func GetPrefixes(key string) ([]netip.Prefix, error) {
	val, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(val) == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for part := range strings.SplitSeq(val, ",") {
		s := strings.TrimSpace(part)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("env: invalid CIDR prefix in %q: %w", key, err)
			}
			prefixes = append(prefixes, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("env: invalid IP address in %q: %w", key, err)
		}
		addr = addr.Unmap()
		prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return prefixes, nil
}
