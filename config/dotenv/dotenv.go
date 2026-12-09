// Package dotenv parses .env content and loads key-value pairs into process environment variables.
//
// Supported syntax: blank lines and lines starting with '#' are ignored, leading UTF-8 BOMs
// and optional "export" prefixes are stripped, surrounding single or double quotes on values
// are stripped, duplicate keys within the same input take the last value, and NUL bytes in
// keys or values are rejected.
package dotenv

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

var (
	// ErrNilReader indicates that a nil io.Reader was passed to Parse.
	ErrNilReader = errors.New("dotenv: reader must not be nil")
	// ErrRead indicates that the .env file or input could not be read. Load and LoadOptional
	// also wrap the underlying *fs.PathError, so errors.Is(err, os.ErrNotExist) keeps working.
	ErrRead = errors.New("dotenv: failed to read input")
	// ErrParse indicates that a line is malformed (missing '=', empty key, or NUL byte).
	// The error identifies the source and line number but never echoes the line content.
	ErrParse = errors.New("dotenv: cannot parse input")
	// ErrSetEnv indicates that setting a parsed variable in the process environment failed.
	ErrSetEnv = errors.New("dotenv: failed to set environment variable")
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

type envEntry struct {
	key string
	val string
}

func parseEnv(data []byte, source string) ([]envEntry, error) {
	data = bytes.TrimPrefix(data, utf8BOM)

	var entries []envEntry
	indexByKey := make(map[string]int)
	lineNum := 0
	for rawLine := range bytes.SplitSeq(data, []byte("\n")) {
		lineNum++
		line := strings.TrimSpace(string(rawLine))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Strip optional leading "export" followed by ASCII space or tab.
		if rest, ok := strings.CutPrefix(line, "export"); ok && len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
			line = strings.TrimLeft(rest, " \t")
		}

		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%w %s at line %d: missing '='", ErrParse, source, lineNum)
		}

		key = strings.TrimSpace(key)
		if key == "" {
			return nil, fmt.Errorf("%w %s at line %d: empty key", ErrParse, source, lineNum)
		}
		if strings.IndexByte(key, 0) >= 0 {
			return nil, fmt.Errorf("%w %s at line %d: key contains NUL byte", ErrParse, source, lineNum)
		}

		val = strings.TrimSpace(val)
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		if strings.IndexByte(val, 0) >= 0 {
			return nil, fmt.Errorf("%w %s at line %d: value contains NUL byte", ErrParse, source, lineNum)
		}

		// Later definitions of the same key within the same file override earlier ones.
		if idx, exists := indexByKey[key]; exists {
			entries[idx].val = val
		} else {
			indexByKey[key] = len(entries)
			entries = append(entries, envEntry{key: key, val: val})
		}
	}
	return entries, nil
}

// Parse reads .env content from r and returns the parsed key-value pairs without modifying
// process environment variables. Returns an error if r is nil or any line is malformed.
// See the package documentation for supported .env syntax rules.
func Parse(r io.Reader) (map[string]string, error) {
	if r == nil {
		return nil, ErrNilReader
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRead, err)
	}
	entries, err := parseEnv(data, "input")
	if err != nil {
		return nil, err
	}
	result := make(map[string]string, len(entries))
	for _, entry := range entries {
		result[entry.key] = entry.val
	}
	return result, nil
}

// LoadOptional loads key=value pairs from filePath if the file exists, returning nil
// when the file does not exist. Pre-existing process environment variables are not overwritten.
// See Load and the package documentation for supported .env syntax rules.
func LoadOptional(filePath string) error {
	return load(filePath, true)
}

// Load reads key=value pairs from filePath and sets them as environment variables
// on the current process. Existing environment variables are not overwritten, while
// duplicate keys within the same file take the last value.
// Blank lines and lines starting with '#' are ignored, leading UTF-8 BOMs and optional
// "export" prefixes are stripped, and surrounding single or double quotes on values are stripped.
// Returns an error if filePath does not exist or cannot be parsed. Use LoadOptional if a
// missing file should be ignored.
func Load(filePath string) error {
	return load(filePath, false)
}

func load(filePath string, optional bool) error {
	//nolint:gosec // filePath is intentionally provided by the caller to load a .env file.
	data, err := os.ReadFile(filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && optional {
			return nil
		}
		return fmt.Errorf("%w %s: %w", ErrRead, filePath, err)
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
			return fmt.Errorf("%w %s: %w", ErrSetEnv, entry.key, err)
		}
	}

	return nil
}
