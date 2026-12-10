package dotenv

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
)

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input string
		want  map[string]string
	}{
		{"empty", "", map[string]string{}},
		{"comments and blank lines", "# c\n\n  \t\n  # indented\nA=1\n", map[string]string{"A": "1"}},
		{"CRLF", "A=1\r\nB=2\r\n", map[string]string{"A": "1", "B": "2"}},
		{"BOM", "\xEF\xBB\xBFA=1", map[string]string{"A": "1"}},
		{"export", "export A=1\nexport\tB=2\n", map[string]string{"A": "1", "B": "2"}},
		{"export as key", "export=1\nexported=2\n", map[string]string{"export": "1", "exported": "2"}},
		{"spaces around =", "A = 1 \n", map[string]string{"A": "1"}},
		{"value with =", "URL=postgres://h/db?a=b&c=d\n", map[string]string{"URL": "postgres://h/db?a=b&c=d"}},
		{"empty values", "A=\nB=\"\"\nC=''\n", map[string]string{"A": "", "B": "", "C": ""}},
		{"double quotes", `A="hello world"`, map[string]string{"A": "hello world"}},
		{"single quotes", `A='hello world'`, map[string]string{"A": "hello world"}},
		{"quotes keep inner whitespace", `A="  x  "`, map[string]string{"A": "  x  "}},
		{"other quote inside", `A="it's"` + "\n" + `B='say "hi"'`, map[string]string{"A": "it's", "B": `say "hi"`}},
		{"inline comment", "PORT=8080  # dev port\n", map[string]string{"PORT": "8080"}},
		{"inline comment tab", "PORT=8080\t# dev\n", map[string]string{"PORT": "8080"}},
		{"hash without space is value", "A=abc#def\nB=#notacomment\n", map[string]string{"A": "abc#def", "B": "#notacomment"}},
		{"only a comment", "A= # nothing\n", map[string]string{"A": ""}},
		{"hash inside quotes", `A="a # b"`, map[string]string{"A": "a # b"}},
		{"comment after quotes", `A="a" # note`, map[string]string{"A": "a"}},
		{"comment directly after quotes", `A='a'#note`, map[string]string{"A": "a"}},
		{"duplicate last wins", "A=1\nB=x\nA=2\n", map[string]string{"A": "2", "B": "x"}},
		{"key characters", "a.b-c_D9=1\n_X=2\n-Y=3\n.Z=4\n", map[string]string{"a.b-c_D9": "1", "_X": "2", "-Y": "3", ".Z": "4"}},
		{"unicode value", "A=grüße 👋\n", map[string]string{"A": "grüße 👋"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(strings.NewReader(tc.input))
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			if !maps.Equal(got, tc.want) {
				t.Fatalf("Parse = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParseErrors(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		line        string
	}{
		{"missing =", "A=1\nSECRET_VALUE\n", "line 2"},
		{"empty key", "=secret\n", "line 1"},
		{"key with space", "MY KEY=secret\n", "line 1"},
		{"key starting with digit", "1A=secret\n", "line 1"},
		{"quoted key", `"A"=secret`, "line 1"},
		{"key with semicolon", "A;B=secret\n", "line 1"},
		{"key with NUL", "A\x00=secret\n", "line 1"},
		{"non-ASCII key", "Ä=secret\n", "line 1"},
		{"unterminated double", "A=\"secret\n", "line 1"},
		{"unterminated single", "\n\nA='secret\n", "line 3"},
		{"single quote char", `A="`, "line 1"},
		{"text after quote", `A="secret"x`, "line 1"},
		{"text after quote and space", `A="secret" x`, "line 1"},
		{"mismatched quotes", `A="secret'`, "line 1"},
		{"NUL in value", "A=sec\x00ret\n", "line 1"},
		{"NUL in quoted value", "A=\"sec\x00ret\"\n", "line 1"},
		{"bare export", "export\n", "line 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tc.input))
			if !errors.Is(err, ErrParse) {
				t.Fatalf("Parse err = %v, want ErrParse", err)
			}
			if !strings.Contains(err.Error(), tc.line) {
				t.Errorf("error %q does not report %s", err, tc.line)
			}
			if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "SECRET") {
				t.Errorf("error %q leaks line content", err)
			}
		})
	}
}

func TestParseReaderErrors(t *testing.T) {
	if _, err := Parse(nil); !errors.Is(err, ErrNilReader) {
		t.Errorf("Parse(nil) err = %v, want ErrNilReader", err)
	}
	readErr := errors.New("boom")
	if _, err := Parse(iotest.ErrReader(readErr)); !errors.Is(err, ErrRead) || !errors.Is(err, readErr) {
		t.Errorf("Parse(failing reader) err = %v, want ErrRead wrapping the read error", err)
	}
}

// writeEnv writes content to a .env file in a temporary directory and returns its path.
func writeEnv(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// unsetForTest unsets key for the duration of the test, restoring any previous value.
func unsetForTest(t *testing.T, key string) {
	t.Helper()
	t.Setenv(key, "") // registers restoration of the original value
	if err := os.Unsetenv(key); err != nil {
		t.Fatal(err)
	}
}

func TestLoad(t *testing.T) {
	unsetForTest(t, "DOTENV_NEW")
	unsetForTest(t, "DOTENV_DUP")
	t.Setenv("DOTENV_EXISTING", "from-process")
	t.Setenv("DOTENV_EMPTY_EXISTING", "")

	path := writeEnv(t, "DOTENV_NEW=new # comment\nDOTENV_DUP=first\nDOTENV_DUP=second\n"+
		"DOTENV_EXISTING=from-file\nDOTENV_EMPTY_EXISTING=from-file\n")
	if err := Load(path); err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	for key, want := range map[string]string{
		"DOTENV_NEW":            "new",
		"DOTENV_DUP":            "second",
		"DOTENV_EXISTING":       "from-process", // never overwritten
		"DOTENV_EMPTY_EXISTING": "",             // set-but-empty still counts as set
	} {
		if got := os.Getenv(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
}

func TestLoadSetsNothingOnParseError(t *testing.T) {
	unsetForTest(t, "DOTENV_BEFORE_ERROR")
	path := writeEnv(t, "DOTENV_BEFORE_ERROR=1\nnot valid\n")
	if err := Load(path); !errors.Is(err, ErrParse) || !strings.Contains(err.Error(), path) {
		t.Fatalf("Load err = %v, want ErrParse naming %s", err, path)
	}
	if _, set := os.LookupEnv("DOTENV_BEFORE_ERROR"); set {
		t.Fatal("Load set variables from a file with a parse error")
	}
}

func TestLoadMissingFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing.env")
	err := Load(missing)
	if !errors.Is(err, ErrRead) || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load(missing) err = %v, want ErrRead wrapping os.ErrNotExist", err)
	}
	if strings.Count(err.Error(), missing) != 1 {
		t.Errorf("Load(missing) err = %q, want the path exactly once", err)
	}
	if err := LoadOptional(missing); err != nil {
		t.Fatalf("LoadOptional(missing) = %v, want nil", err)
	}
}

func TestLoadOptionalStillReportsOtherErrors(t *testing.T) {
	if err := LoadOptional(t.TempDir()); !errors.Is(err, ErrRead) {
		t.Errorf("LoadOptional(directory) err = %v, want ErrRead", err)
	}
	if err := LoadOptional(writeEnv(t, "bad line\n")); !errors.Is(err, ErrParse) {
		t.Errorf("LoadOptional(malformed) err = %v, want ErrParse", err)
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		path := writeEnv(t, "A=1\n")
		if err := os.Chmod(path, 0o000); err != nil {
			t.Fatal(err)
		}
		if err := LoadOptional(path); !errors.Is(err, ErrRead) || !errors.Is(err, os.ErrPermission) {
			t.Errorf("LoadOptional(unreadable) err = %v, want ErrRead wrapping os.ErrPermission", err)
		}
	}
}

func FuzzParseEnv(f *testing.F) {
	for _, seed := range []string{
		"KEY=VALUE\n",
		"# comment\r\nexport FOO=\"bar baz\" # note\r\n",
		"=missing_key\n",
		"NO_EQUALS\n",
		"QUOTED=''\n",
		"A=\"unterminated\n",
		"PORT=80 # c\nB='x'#y\n",
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := parseEnv(data, ".env")
		if err != nil {
			if !errors.Is(err, ErrParse) {
				t.Fatalf("parseEnv error %v does not wrap ErrParse", err)
			}
			return
		}
		seen := make(map[string]bool)
		for _, e := range entries {
			if !validKey(e.key) || seen[e.key] {
				t.Fatalf("parseEnv returned invalid or duplicate key %q", e.key)
			}
			seen[e.key] = true
			if strings.ContainsAny(e.val, "\x00\n") {
				t.Fatalf("parseEnv returned NUL or newline in value %q", e.val)
			}
		}
	})
}
