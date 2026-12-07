package stackdriver

import (
	"log/slog"
	"strconv"
	"strings"
)

// Google Cloud Logging severity levels mapped onto slog.Level values.
// Standard slog levels are DEBUG (-4), INFO (0), WARN (4), and ERROR (8).
const (
	DEBUG     = slog.LevelDebug
	INFO      = slog.LevelInfo
	NOTICE    = slog.Level(2)
	WARNING   = slog.LevelWarn
	ERROR     = slog.LevelError
	CRITICAL  = slog.Level(10)
	ALERT     = slog.Level(12)
	EMERGENCY = slog.Level(14)
)

var levelNames = map[slog.Level]string{
	NOTICE:    "NOTICE",
	WARNING:   "WARNING",
	CRITICAL:  "CRITICAL",
	ALERT:     "ALERT",
	EMERGENCY: "EMERGENCY",
}

// ReplaceLogLevel rewrites the top-level slog "level" attribute to Google Cloud Logging's "severity".
func ReplaceLogLevel(groups []string, a slog.Attr) slog.Attr {
	if len(groups) == 0 && a.Key == slog.LevelKey {
		level, ok := a.Value.Any().(slog.Level)
		if !ok {
			return a
		}
		value, ok := levelNames[level]
		if !ok {
			value = level.String()
		}
		a.Key = "severity"
		a.Value = slog.StringValue(value)
		return a
	}
	return a
}

// ParseLogLevel parses a Cloud Logging severity name (or integer level) into a slog.Leveler.
// Defaults to INFO if value is empty or unrecognized.
func ParseLogLevel(value string) slog.Leveler {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		return INFO
	}

	switch v {
	case "debug":
		return DEBUG
	case "info":
		return INFO
	case "notice":
		return NOTICE
	case "warn", "warning":
		return WARNING
	case "error":
		return ERROR
	case "critical":
		return CRITICAL
	case "alert":
		return ALERT
	case "emergency":
		return EMERGENCY
	}

	if i, err := strconv.Atoi(v); err == nil {
		return slog.Level(i)
	}
	return INFO
}
