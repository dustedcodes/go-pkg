package digest_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/dustedcodes/go-pkg/security/digest"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestFieldsKnownAnswers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		fields []string
		want   string
	}{
		{
			name:   "no fields hashes empty input",
			fields: nil,
			// SHA-256("") from FIPS 180-4 test vectors.
			want: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		},
		{
			name:   "single empty field",
			fields: []string{""},
			want:   sha256Hex("0:"),
		},
		{
			name:   "single field",
			fields: []string{"abc"},
			// Literal vector computed with `printf '3:abc' | shasum -a 256`.
			want: "aab5f9ae99b2e38fb462025c8f72f570c9c811705d2a4277dc855d7fa293fe97",
		},
		{
			name:   "multiple fields are length-prefixed",
			fields: []string{"ab", "c"},
			// Literal vector computed with `printf '2:ab1:c' | openssl dgst -sha256`.
			want: "430fb1b4ac43316eca81fab27a1930ab8eff8fef6a1dc7903dce44bbc2790dc5",
		},
		{
			name:   "multi-byte UTF-8 uses byte length",
			fields: []string{"café"},
			want:   sha256Hex("5:café"),
		},
		{
			name:   "multi-digit length",
			fields: []string{strings.Repeat("x", 12)},
			want:   sha256Hex("12:" + strings.Repeat("x", 12)),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := digest.Fields(tc.fields...); got != tc.want {
				t.Errorf("Fields(%q) = %s, want %s", tc.fields, got, tc.want)
			}
		})
	}
}

func TestFieldsDistinguishesFieldBoundaries(t *testing.T) {
	t.Parallel()

	lists := [][]string{
		{"abc"},
		{"ab", "c"},
		{"a", "bc"},
		{"abc", ""},
		{"", "abc"},
		{"1:a"},
		{"a", ""},
		{"a"},
		{""},
		{"", ""},
		{},
	}

	seen := make(map[string][]string, len(lists))
	for _, fields := range lists {
		got := digest.Fields(fields...)
		if len(got) != sha256.Size*2 {
			t.Fatalf("Fields(%q) length = %d, want %d", fields, len(got), sha256.Size*2)
		}
		if got != strings.ToLower(got) {
			t.Errorf("Fields(%q) = %s, want lowercase hex", fields, got)
		}
		if prev, ok := seen[got]; ok {
			t.Errorf("Fields(%q) collides with Fields(%q)", fields, prev)
		}
		seen[got] = fields
	}
}

func TestFieldsDoesNotMutateInput(t *testing.T) {
	t.Parallel()

	fields := []string{"a", "b"}
	_ = digest.Fields(fields...)
	if !slices.Equal(fields, []string{"a", "b"}) {
		t.Errorf("Fields mutated its input: %q", fields)
	}
}

func TestFieldsConcurrent(t *testing.T) {
	t.Parallel()

	want := digest.Fields("a", "b")
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if got := digest.Fields("a", "b"); got != want {
				t.Errorf("Fields = %s, want %s", got, want)
			}
		})
	}
	wg.Wait()
}

func FuzzFieldsInjective(f *testing.F) {
	f.Add("ab", "c", "a", "bc")
	f.Add("abc", "", "", "abc")
	f.Add("1:a", "", "a", "")

	f.Fuzz(func(t *testing.T, a, b, c, d string) {
		left, right := []string{a, b}, []string{c, d}
		if slices.Equal(left, right) {
			return
		}
		if digest.Fields(left...) == digest.Fields(right...) {
			t.Fatalf("Fields(%q) == Fields(%q)", left, right)
		}
	})
}

func ExampleFields() {
	// Joining fields would make these two inputs collide; Fields keeps them apart.
	fmt.Println(digest.Fields("ab", "c") == digest.Fields("a", "bc"))
	fmt.Println(digest.Fields("ab", "c"))
	// Output:
	// false
	// 430fb1b4ac43316eca81fab27a1930ab8eff8fef6a1dc7903dce44bbc2790dc5
}
