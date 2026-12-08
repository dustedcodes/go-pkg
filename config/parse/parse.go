// Package parse provides fault-tolerant typed string parsers with default fallbacks.
// Leading and trailing whitespace is trimmed before parsing.
package parse

import (
	"math"
	"strconv"
	"strings"
	"time"
)

// Bool parses a string into a boolean value after trimming whitespace.
// If the value cannot be parsed then fallback is returned.
func Bool(val string, fallback bool) bool {
	b, err := strconv.ParseBool(strings.TrimSpace(val))
	if err != nil {
		return fallback
	}
	return b
}

// Int parses a string into an int value after trimming whitespace.
// If the value cannot be parsed then fallback is returned.
func Int(val string, fallback int) int {
	i, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil {
		return fallback
	}
	return i
}

// Int64 parses a string into an int64 value after trimming whitespace.
// If the value cannot be parsed then fallback is returned.
func Int64(val string, fallback int64) int64 {
	i, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
	if err != nil {
		return fallback
	}
	return i
}

// Float64 parses a string into a finite float64 value after trimming whitespace.
// NaN, +/-Inf, or unparseable values return fallback.
func Float64(val string, fallback float64) float64 {
	f, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return fallback
	}
	return f
}

// Duration parses a string into a duration after trimming whitespace.
// If the value cannot be parsed then fallback is returned.
func Duration(val string, fallback time.Duration) time.Duration {
	d, err := time.ParseDuration(strings.TrimSpace(val))
	if err != nil {
		return fallback
	}
	return d
}
