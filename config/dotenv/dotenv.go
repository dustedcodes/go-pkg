// Package dotenv loads key-value pairs from .env files into process environment variables.
package dotenv

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

type envEntry struct {
	key string
	val string
}

func parseEnv(data []byte, filePath string) ([]envEntry, error) {
	var entries []envEntry
	lineNum := 0
	for rawLine := range strings.SplitSeq(string(data), "\n") {
		lineNum++
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Strip optional leading "export " prefix.
		line = strings.TrimPrefix(line, "export ")

		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("cannot parse .env file %s at line %d: missing '='", filePath, lineNum)
		}

		key = strings.TrimSpace(key)
		if key == "" {
			return nil, fmt.Errorf("cannot parse .env file %s at line %d: empty key", filePath, lineNum)
		}

		val = strings.TrimSpace(val)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}

		entries = append(entries, envEntry{key: key, val: val})
	}
	return entries, nil
}

// Load reads key=value pairs from filePath and sets them as environment variables
// on the current process. Existing environment variables are not overwritten.
// Blank lines and lines starting with '#' are ignored, and surrounding single or
// double quotes on values are stripped.
// If optional is true and the file does not exist, Load returns nil.
func Load(filePath string, optional bool) error {
	//nolint:gosec // filePath is intentionally provided by the caller to load a .env file.
	data, err := os.ReadFile(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && optional {
			return nil
		}
		return fmt.Errorf("failed to read file %s: %w", filePath, err)
	}

	entries, err := parseEnv(data, filePath)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		// Do not overwrite environment variables that are already set in the process.
		if _, exists := os.LookupEnv(entry.key); exists {
			continue
		}
		if err := os.Setenv(entry.key, entry.val); err != nil {
			return fmt.Errorf("failed to set env var %s: %w", entry.key, err)
		}
	}

	return nil
}
