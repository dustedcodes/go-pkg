package logfmt

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
)

// ParseLevel parses a log level string into a slog.Level.
// It accepts standard slog level names (DEBUG, INFO, WARN, WARNING, ERROR),
// slog level offsets (such as INFO+2 or ERROR-1), and integer level values.
// Parsing is case-insensitive and ignores surrounding whitespace.
func ParseLevel(value string) (slog.Level, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return slog.LevelInfo, errors.New("logfmt: empty log level")
	}

	if strings.EqualFold(trimmed, "WARNING") {
		return slog.LevelWarn, nil
	}

	var level slog.Level
	if err := level.UnmarshalText([]byte(trimmed)); err == nil {
		return level, nil
	}

	if i, err := strconv.Atoi(trimmed); err == nil {
		return slog.Level(i), nil
	}

	return slog.LevelInfo, fmt.Errorf("logfmt: invalid log level %q", value)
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
