package logfmt

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
)

var (
	// ErrEmptyLevel is returned when ParseLevel receives an empty or whitespace-only string.
	ErrEmptyLevel = errors.New("logfmt: empty log level")
	// ErrInvalidLevel is returned when ParseLevel cannot parse the given log level string.
	ErrInvalidLevel = errors.New("logfmt: invalid log level")
	// ErrUninitialized is returned by (*Handler).Handle when a nil or zero-value Handler
	// is used without calling NewHandler.
	ErrUninitialized = errors.New("logfmt: handler is not initialized")
	// ErrWrite is returned by (*Handler).Handle when formatting or writing a record fails.
	ErrWrite = errors.New("logfmt: failed writing record")
)

// ParseLevel parses a log level string into a slog.Level.
// It accepts standard slog level names (DEBUG, INFO, WARN, WARNING, ERROR),
// slog level offsets (such as INFO+2, WARNING+1, or ERROR-1), and integer level values.
// Parsing is case-insensitive and ignores surrounding whitespace.
func ParseLevel(value string) (slog.Level, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return slog.LevelInfo, ErrEmptyLevel
	}

	// Normalize WARNING (including offsets like WARNING+1 / WARNING-2) to WARN.
	normalized := trimmed
	if len(trimmed) >= len("WARNING") && strings.EqualFold(trimmed[:len("WARNING")], "WARNING") {
		rest := trimmed[len("WARNING"):]
		if rest == "" || rest[0] == '+' || rest[0] == '-' {
			normalized = "WARN" + rest
		}
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(normalized)); err == nil {
		return level, nil
	}

	if i, err := strconv.Atoi(trimmed); err == nil {
		return slog.Level(i), nil
	}

	return slog.LevelInfo, fmt.Errorf("%w %q", ErrInvalidLevel, value)
}

// ParseLevelOrDefault parses value using ParseLevel, returning fallback if value
// is empty or cannot be parsed.
func ParseLevelOrDefault(value string, fallback slog.Level) slog.Level {
	level, err := ParseLevel(value)
	if err != nil {
		return fallback
	}
	return level
}
