// Package dotenv parses .env content and loads key-value pairs into process environment variables.
//
// Supported syntax:
//
//   - Blank lines and lines starting with '#' are ignored; a leading UTF-8 BOM is stripped.
//   - An optional "export " prefix is stripped.
//   - Keys must match [-._a-zA-Z][-._a-zA-Z0-9]* (the Kubernetes environment variable rule).
//   - Values may be wrapped in single or double quotes, which are stripped; everything between
//     them is kept literally, including '#'. A quote that is opened but not closed is an error.
//   - A '#' preceded by a space or tab starts a comment after an unquoted value or after the
//     closing quote ("PORT=8080 # dev" sets "8080").
//   - Duplicate keys within the same input take the last value; NUL bytes are rejected.
//
// There is no variable interpolation, no escape sequences, and no multi-line values.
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
	// ErrParse indicates that a line is malformed (missing '=', invalid key, unterminated
	// quote, text after a closing quote, or NUL byte). The error identifies the source and
	// line number but never echoes the line content.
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
		parseErr := func(reason string) error {
			return fmt.Errorf("%w %s at line %d: %s", ErrParse, source, lineNum, reason)
		}

		// Strip optional leading "export" followed by ASCII space or tab.
		if rest, ok := strings.CutPrefix(line, "export"); ok && len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
			line = strings.TrimLeft(rest, " \t")
		}

		key, rawVal, ok := strings.Cut(line, "=")
		if !ok {
			return nil, parseErr("missing '='")
		}
		key = strings.TrimSpace(key)
		if !validKey(key) {
			return nil, parseErr("invalid key, must match [-._a-zA-Z][-._a-zA-Z0-9]*")
		}
		val, reason := parseValue(rawVal)
		if reason != "" {
			return nil, parseErr(reason)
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

// validKey reports whether key matches [-._a-zA-Z][-._a-zA-Z0-9]*.
func validKey(key string) bool {
	if key == "" {
		return false
	}
	for i := range len(key) {
		c := key[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isLetter && c != '-' && c != '.' && c != '_' && (i == 0 || !isDigit) {
			return false
		}
	}
	return true
}

// parseValue parses everything after the '=' of a line (already free of surrounding
// line whitespace). It returns the value, or a non-empty reason if it is malformed.
func parseValue(raw string) (val, reason string) {
	trimmed := strings.TrimLeft(raw, " \t")
	if trimmed != "" && (trimmed[0] == '"' || trimmed[0] == '\'') {
		quote := trimmed[0]
		end := strings.IndexByte(trimmed[1:], quote)
		if end < 0 {
			return "", "unterminated quoted value"
		}
		val = trimmed[1 : 1+end]
		if rest := strings.TrimLeft(trimmed[2+end:], " \t"); rest != "" && rest[0] != '#' {
			return "", "unexpected characters after closing quote"
		}
	} else {
		val = strings.TrimSpace(stripComment(raw))
	}
	if strings.IndexByte(val, 0) >= 0 {
		return "", "value contains NUL byte"
	}
	return val, ""
}

// stripComment cuts an unquoted value at the first '#' preceded by a space or tab.
func stripComment(raw string) string {
	for i := 1; i < len(raw); i++ {
		if raw[i] == '#' && (raw[i-1] == ' ' || raw[i-1] == '\t') {
			return raw[:i]
		}
	}
	return raw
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
// duplicate keys within the same file take the last value. Nothing is set if any line is
// malformed. Returns an error if filePath does not exist or cannot be parsed; use
// LoadOptional if a missing file should be ignored. See the package documentation for
// supported .env syntax rules.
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
		return fmt.Errorf("%w: %w", ErrRead, err) // *fs.PathError already names the file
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
