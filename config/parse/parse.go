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
// If the value cannot be parsed then the default will be returned.
func Bool(val string, def bool) bool {
	b, err := strconv.ParseBool(strings.TrimSpace(val))
	if err != nil {
		return def
	}
	return b
}

// Int parses a string into an int value after trimming whitespace.
// If the value cannot be parsed then the default will be returned.
func Int(val string, def int) int {
	i, err := strconv.Atoi(strings.TrimSpace(val))
	if err != nil {
		return def
	}
	return i
}

// Int64 parses a string into an int64 value after trimming whitespace.
// If the value cannot be parsed then the default will be returned.
func Int64(val string, def int64) int64 {
	i, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
	if err != nil {
		return def
	}
	return i
}

// Float64 parses a string into a finite float64 value after trimming whitespace.
// NaN, +/-Inf, or unparseable values return the default.
func Float64(val string, def float64) float64 {
	f, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return def
	}
	return f
}

// Duration parses a string into a duration after trimming whitespace.
// If the value cannot be parsed then the default will be returned.
func Duration(val string, def time.Duration) time.Duration {
	d, err := time.ParseDuration(strings.TrimSpace(val))
	if err != nil {
		return def
	}
	return d
}
