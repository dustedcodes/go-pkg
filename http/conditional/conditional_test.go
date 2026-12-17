package conditional_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dustedcodes/go-pkg/http/conditional"
	"github.com/dustedcodes/go-pkg/security/digest"
)

var public = conditional.Policy{Scope: conditional.Public, MaxAge: time.Hour}

func mustETag(t *testing.T, opaque string) conditional.ETag {
	t.Helper()
	etag, err := conditional.NewETag(opaque)
	if err != nil {
		t.Fatalf("NewETag(%q): %v", opaque, err)
	}
	return etag
}

func TestNewETag(t *testing.T) {
	t.Parallel()

	valid := []string{"abc", "a,b", "!#$%&'()*+-./0123456789:;<=>?@[\\]^_`{|}~", "W/x"}
	for _, opaque := range valid {
		etag, err := conditional.NewETag(opaque)
		if err != nil {
			t.Errorf("NewETag(%q) error = %v", opaque, err)
			continue
		}
		if got, want := etag.String(), `"`+opaque+`"`; got != want {
			t.Errorf("NewETag(%q).String() = %q, want %q", opaque, got, want)
		}
		if etag.IsZero() {
			t.Errorf("NewETag(%q).IsZero() = true", opaque)
		}
	}

	invalid := []string{"", `a"b`, "a b", "a\tb", "a\nb", "a\x00b", "a\x7fb", "café", `"abc"`}
	for _, opaque := range invalid {
		etag, err := conditional.NewETag(opaque)
		if !errors.Is(err, conditional.ErrInvalidETag) {
			t.Errorf("NewETag(%q) error = %v, want ErrInvalidETag", opaque, err)
		}
		if !etag.IsZero() {
			t.Errorf("NewETag(%q) = %q, want zero ETag on error", opaque, etag)
		}
		if opaque != "" && strings.Contains(err.Error(), opaque) {
			t.Errorf("NewETag(%q) error %q echoes the input", opaque, err)
		}
	}
}

func TestETagFromFields(t *testing.T) {
	t.Parallel()

	got := conditional.ETagFromFields("seed", "2026", "hash")
	if want := `"` + digest.Fields("seed", "2026", "hash") + `"`; got.String() != want {
		t.Errorf("ETagFromFields = %q, want %q", got, want)
	}
	if conditional.ETagFromFields("ab", "c") == conditional.ETagFromFields("a", "bc") {
		t.Error("ETagFromFields collides across field boundaries")
	}
	if conditional.ETagFromFields().IsZero() {
		t.Error("ETagFromFields() is zero, want the digest of no fields")
	}
}

func TestZeroETag(t *testing.T) {
	t.Parallel()

	var etag conditional.ETag
	if !etag.IsZero() || etag.String() != "" {
		t.Errorf("zero ETag: IsZero = %v, String = %q", etag.IsZero(), etag.String())
	}
}

func TestNotModifiedCacheControl(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		policy   conditional.Policy
		want     string
		wantETag bool
	}{
		{"zero policy is no-store", conditional.Policy{}, "no-store", false},
		{"no-store ignores max-age", conditional.Policy{MaxAge: time.Hour}, "no-store", false},
		{"unknown scope fails closed", conditional.Policy{Scope: "shared", MaxAge: time.Hour}, "no-store", false},
		{"public", public, "public, max-age=3600", true},
		{"private", conditional.Policy{Scope: conditional.Private, MaxAge: 5 * time.Minute}, "private, max-age=300", true},
		{"truncates to seconds", conditional.Policy{Scope: conditional.Public, MaxAge: 1999 * time.Millisecond}, "public, max-age=1", true},
		{"zero max-age revalidates", conditional.Policy{Scope: conditional.Public}, "public, max-age=0", true},
		{"negative max-age clamps", conditional.Policy{Scope: conditional.Public, MaxAge: -time.Hour}, "public, max-age=0", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			etag := mustETag(t, "v1")
			w := httptest.NewRecorder()
			w.Header().Set("ETag", `"stale"`)
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.Header.Set("If-None-Match", etag.String())

			got := conditional.NotModified(w, r, tc.policy, etag)

			if cc := w.Header().Get("Cache-Control"); cc != tc.want {
				t.Errorf("Cache-Control = %q, want %q", cc, tc.want)
			}
			gotETag := w.Header().Get("ETag")
			switch {
			case tc.wantETag && gotETag != etag.String():
				t.Errorf("ETag = %q, want %q", gotETag, etag)
			case !tc.wantETag && gotETag != "":
				t.Errorf("ETag = %q, want none", gotETag)
			}
			if got != tc.wantETag {
				t.Errorf("NotModified = %v, want %v", got, tc.wantETag)
			}
		})
	}
}

func TestNotModifiedIfNoneMatch(t *testing.T) {
	t.Parallel()

	const tag = `"v1"`
	tests := []struct {
		name   string
		values []string
		want   bool
	}{
		{"absent", nil, false},
		{"exact", []string{`"v1"`}, true},
		{"weak prefix", []string{`W/"v1"`}, true},
		{"wildcard", []string{`*`}, true},
		{"wildcard with whitespace", []string{" * "}, true},
		{"list", []string{`"v0", "v1"`}, true},
		{"list without spaces", []string{`"v0","v1"`}, true},
		{"empty members", []string{`,, "v0" ,,"v1",`}, true},
		{"second header line", []string{`"v0"`, `"v1"`}, true},
		{"different", []string{`"v2"`}, false},
		{"unquoted", []string{`v1`}, false},
		{"case-sensitive", []string{`"V1"`}, false},
		{"lowercase weak prefix is not weak", []string{`w/"v1"`}, false},
		{"tag prefix only", []string{`"v"`}, false},
		{"unterminated", []string{`"v1`}, false},
		{"junk after tag", []string{`"v0"x, "v1"`}, false},
		{"malformed stops the scan", []string{`x, "v1"`}, false},
		{"wildcard inside list is malformed", []string{`"v0", *`}, false},
		{"control character", []string{"\"v\x001\""}, false},
		{"empty", []string{""}, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, v := range tc.values {
				r.Header.Add("If-None-Match", v)
			}
			got := conditional.NotModified(w, r, public, mustETag(t, "v1"))
			if got != tc.want {
				t.Errorf("NotModified(If-None-Match: %q) = %v, want %v", tc.values, got, tc.want)
			}
			if tc.want && w.Code != http.StatusNotModified {
				t.Errorf("status = %d, want 304", w.Code)
			}
			if !tc.want && w.Code != http.StatusOK {
				t.Errorf("status = %d, want nothing written (200 default)", w.Code)
			}
			if w.Header().Get("ETag") != tag {
				t.Errorf("ETag = %q, want %q", w.Header().Get("ETag"), tag)
			}
		})
	}
}

func TestNotModifiedTagWithComma(t *testing.T) {
	t.Parallel()

	etag := mustETag(t, "a,b")
	for _, header := range []string{`"a,b"`, `"x", W/"a,b"`} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("If-None-Match", header)
		if !conditional.NotModified(w, r, public, etag) {
			t.Errorf("If-None-Match %q did not match %s", header, etag)
		}
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("If-None-Match", `"a", "b"`)
	if conditional.NotModified(w, r, public, etag) {
		t.Errorf(`If-None-Match "a", "b" matched %s`, etag)
	}
}

func TestNotModifiedMethods(t *testing.T) {
	t.Parallel()

	tests := []struct {
		method string
		want   bool
	}{
		{http.MethodGet, true},
		{http.MethodHead, true},
		{http.MethodPost, false},
		{http.MethodPut, false},
		{http.MethodDelete, false},
		{http.MethodOptions, false},
	}

	for _, tc := range tests {
		t.Run(tc.method, func(t *testing.T) {
			t.Parallel()
			etag := mustETag(t, "v1")
			w := httptest.NewRecorder()
			r := httptest.NewRequest(tc.method, "/", nil)
			r.Header.Set("If-None-Match", "*")
			if got := conditional.NotModified(w, r, public, etag); got != tc.want {
				t.Errorf("NotModified(%s) = %v, want %v", tc.method, got, tc.want)
			}
			if w.Header().Get("ETag") != etag.String() {
				t.Errorf("ETag = %q, want %q", w.Header().Get("ETag"), etag)
			}
		})
	}
}

func TestNotModifiedZeroETag(t *testing.T) {
	t.Parallel()

	w := httptest.NewRecorder()
	w.Header().Set("ETag", `"stale"`)
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("If-None-Match", "*")

	if conditional.NotModified(w, r, public, conditional.ETag{}) {
		t.Error("NotModified with a zero ETag = true, want false")
	}
	if got := w.Header().Get("Cache-Control"); got != "public, max-age=3600" {
		t.Errorf("Cache-Control = %q, want public, max-age=3600", got)
	}
	if got := w.Header().Get("ETag"); got != "" {
		t.Errorf("ETag = %q, want none", got)
	}
}

func TestNotModifiedNilArguments(t *testing.T) {
	t.Parallel()

	etag := mustETag(t, "v1")
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("If-None-Match", "*")
	if conditional.NotModified(nil, r, public, etag) {
		t.Error("NotModified(nil writer) = true")
	}
	w := httptest.NewRecorder()
	if conditional.NotModified(w, nil, public, etag) {
		t.Error("NotModified(nil request) = true")
	}
	if len(w.Header()) != 0 {
		t.Errorf("NotModified(nil request) set headers: %v", w.Header())
	}
}

func TestNotModifiedThroughServer(t *testing.T) {
	t.Parallel()

	etag := mustETag(t, "v1")
	var renders int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if conditional.NotModified(w, r, public, etag) {
			return
		}
		mu.Lock()
		renders++
		mu.Unlock()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("hello"))
	}))
	t.Cleanup(srv.Close)

	do := func(ifNoneMatch string) (int, http.Header, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		if ifNoneMatch != "" {
			req.Header.Set("If-None-Match", ifNoneMatch)
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, resp.Header, string(body)
	}

	status, header, body := do("")
	if status != http.StatusOK || body != "hello" {
		t.Fatalf("first request: %d %q", status, body)
	}
	got := header.Get("ETag")

	status, header, body = do(got)
	if status != http.StatusNotModified || body != "" {
		t.Errorf("revalidation: %d %q, want 304 with no body", status, body)
	}
	if header.Get("ETag") != got || header.Get("Cache-Control") != "public, max-age=3600" {
		t.Errorf("304 headers: ETag %q Cache-Control %q", header.Get("ETag"), header.Get("Cache-Control"))
	}
	mu.Lock()
	defer mu.Unlock()
	if renders != 1 {
		t.Errorf("renders = %d, want 1 (304 must skip rendering)", renders)
	}
}

func TestNotModifiedConcurrent(t *testing.T) {
	t.Parallel()

	etag := conditional.ETagFromFields("v1")
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if i%2 == 0 {
				r.Header.Set("If-None-Match", etag.String())
			}
			if got, want := conditional.NotModified(w, r, public, etag), i%2 == 0; got != want {
				t.Errorf("request %d: NotModified = %v, want %v", i, got, want)
			}
		})
	}
	wg.Wait()
}

func FuzzNotModified(f *testing.F) {
	f.Add("v1", `"v1"`)
	f.Add("v1", `W/"v1", "v2"`)
	f.Add("a,b", `"a,b"`)
	f.Add("v1", `"v1`)
	f.Add("v1", "*")
	f.Add("v1", `,,W/"",*`)

	f.Fuzz(func(t *testing.T, opaque, ifNoneMatch string) {
		etag, err := conditional.NewETag(opaque)
		if err != nil {
			if !etag.IsZero() {
				t.Fatalf("NewETag(%q) returned %q with error", opaque, etag)
			}
			return
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header["If-None-Match"] = []string{ifNoneMatch}
		got := conditional.NotModified(w, r, public, etag)

		// A 304 is only allowed when the client named this exact tag or sent "*".
		if got && strings.Trim(ifNoneMatch, " \t") != "*" && !strings.Contains(ifNoneMatch, etag.String()) {
			t.Fatalf("If-None-Match %q matched %s", ifNoneMatch, etag)
		}
		// The client echoing the tag back must always match.
		w = httptest.NewRecorder()
		r.Header["If-None-Match"] = []string{etag.String()}
		if !conditional.NotModified(w, r, public, etag) {
			t.Fatalf("If-None-Match %s did not match itself", etag)
		}
	})
}

func ExampleNotModified() {
	handler := func(w http.ResponseWriter, r *http.Request) {
		// Derive the tag from every input that changes the response, before rendering.
		etag := conditional.ETagFromFields("build-42", "post-hash")
		policy := conditional.Policy{Scope: conditional.Public, MaxAge: time.Hour}
		if conditional.NotModified(w, r, policy, etag) {
			return // 304 already written; skip rendering
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "expensive page")
	}

	first := httptest.NewRecorder()
	handler(first, httptest.NewRequest(http.MethodGet, "/post", nil))
	fmt.Println(first.Code, first.Header().Get("Cache-Control"))

	revalidate := httptest.NewRequest(http.MethodGet, "/post", nil)
	revalidate.Header.Set("If-None-Match", first.Header().Get("ETag"))
	second := httptest.NewRecorder()
	handler(second, revalidate)
	fmt.Println(second.Code, second.Body.Len())
	// Output:
	// 200 public, max-age=3600
	// 304 0
}
