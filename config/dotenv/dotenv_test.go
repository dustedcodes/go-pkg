package dotenv

import (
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

	if err := Load(envPath, false); err != nil {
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
	if err := Load(missing, true); err != nil {
		t.Fatalf("expected nil for optional missing file, got: %v", err)
	}
	if err := Load(missing, false); err == nil {
		t.Fatal("expected error for required missing file")
	}
}

func TestLoad_MalformedLineDoesNotLeakValue(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	secret := "SUPER_SECRET_WITHOUT_EQUALS"
	if err := os.WriteFile(envPath, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatalf("failed to write .env: %v", err)
	}

	err := Load(envPath, false)
	if err == nil {
		t.Fatal("expected parse error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error message leaked line content: %v", err)
	}
}

func FuzzParseEnv(f *testing.F) {
	f.Add([]byte("KEY=VALUE\n"))
	f.Add([]byte("# comment\r\nexport FOO=\"bar baz\"\r\n"))
	f.Add([]byte("=missing_key\n"))
	f.Add([]byte("NO_EQUALS\n"))
	f.Add([]byte("QUOTED=''\n"))

	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = parseEnv(data, ".env")
	})
}
