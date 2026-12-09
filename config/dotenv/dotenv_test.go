package dotenv

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoad_ParsesCommentsQuotesCRLFAndPreservesExisting(t *testing.T) {
	t.Setenv("DOTENV_EXISTING", "already-set")

	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	content := "# comment line\r\n" +
		"\t \r\n" +
		"DOTENV_PLAIN=hello\r\n" +
		"DOTENV_DOUBLE=\"hello world\"\r\n" +
		"DOTENV_SINGLE='single value'\r\n" +
		"export DOTENV_EXPORTED=exported_val\r\n" +
		"DOTENV_EXISTING=should-not-overwrite\r\n"

	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write .env: %v", err)
	}

	t.Cleanup(func() {
		for _, k := range []string{"DOTENV_PLAIN", "DOTENV_DOUBLE", "DOTENV_SINGLE", "DOTENV_EXPORTED"} {
			_ = os.Unsetenv(k)
		}
	})

	if err := Load(envPath); err != nil {
		t.Fatalf("Load failed: %v", err)
	}

	checks := map[string]string{
		"DOTENV_PLAIN":    "hello",
		"DOTENV_DOUBLE":   "hello world",
		"DOTENV_SINGLE":   "single value",
		"DOTENV_EXPORTED": "exported_val",
		"DOTENV_EXISTING": "already-set",
	}
	for k, want := range checks {
		if got := os.Getenv(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
}

func TestLoad_OptionalMissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist.env")
	if err := LoadOptional(missing); err != nil {
		t.Fatalf("expected nil for optional missing file, got: %v", err)
	}
	if err := Load(missing); err == nil {
		t.Fatal("expected error for required missing file")
	}
}

func TestLoad_MalformedLineAndNULBytesDoNotLeakValue(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	secret := "SUPER_SECRET_WITHOUT_EQUALS"
	if err := os.WriteFile(envPath, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatalf("failed to write .env: %v", err)
	}

	err := Load(envPath)
	if err == nil {
		t.Fatal("expected parse error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error message leaked line content: %v", err)
	}

	if _, parseErr := Parse(strings.NewReader("BAD\x00KEY=val\n")); parseErr == nil {
		t.Error("expected error for NUL byte in key")
	}
	if _, parseErr := Parse(strings.NewReader("GOOD_KEY=secret\x00value\n")); parseErr == nil {
		t.Error("expected error for NUL byte in value")
	} else if strings.Contains(parseErr.Error(), "secret") {
		t.Errorf("NUL byte error leaked value: %v", parseErr)
	}
}

func TestLoad_DuplicateKeyLastWinsBOMAndExportTab(t *testing.T) {
	t.Setenv("DOTENV_PREEXISTING", "keep-me")

	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	content := "\xef\xbb\xbfDOTENV_BOM=ok\n" +
		"export\tDOTENV_TAB=tabval\n" +
		"DOTENV_DUP=first\n" +
		"DOTENV_DUP=second\n" +
		"DOTENV_PREEXISTING=override-attempt\n"

	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write .env: %v", err)
	}
	t.Cleanup(func() {
		for _, k := range []string{"DOTENV_BOM", "DOTENV_TAB", "DOTENV_DUP"} {
			_ = os.Unsetenv(k)
		}
	})

	if err := LoadOptional(envPath); err != nil {
		t.Fatalf("LoadOptional failed: %v", err)
	}
	if got := os.Getenv("DOTENV_BOM"); got != "ok" {
		t.Errorf("DOTENV_BOM = %q, want ok", got)
	}
	if got := os.Getenv("DOTENV_TAB"); got != "tabval" {
		t.Errorf("DOTENV_TAB = %q, want tabval", got)
	}
	if got := os.Getenv("DOTENV_DUP"); got != "second" {
		t.Errorf("DOTENV_DUP = %q, want second", got)
	}
	if got := os.Getenv("DOTENV_PREEXISTING"); got != "keep-me" {
		t.Errorf("DOTENV_PREEXISTING = %q, want keep-me", got)
	}

	parsed, err := Parse(strings.NewReader(content))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if parsed["DOTENV_DUP"] != "second" || parsed["DOTENV_BOM"] != "ok" {
		t.Fatalf("Parse got unexpected map: %#v", parsed)
	}
}

func FuzzParseEnv(f *testing.F) {
	f.Add([]byte("KEY=VALUE\n"))
	f.Add([]byte("# comment\r\nexport FOO=\"bar baz\"\r\n"))
	f.Add([]byte("=missing_key\n"))
	f.Add([]byte("NO_EQUALS\n"))
	f.Add([]byte("QUOTED=''\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := parseEnv(data, ".env")
		if err != nil {
			if !errors.Is(err, ErrParse) {
				t.Fatalf("parseEnv error %v does not wrap ErrParse", err)
			}
			return
		}
		for _, e := range entries {
			if e.key == "" {
				t.Fatal("parseEnv returned empty key")
			}
			if strings.IndexByte(e.key, 0) >= 0 || strings.IndexByte(e.val, 0) >= 0 {
				t.Fatalf("parseEnv returned NUL byte in entry %+v", e)
			}
		}
	})
}
