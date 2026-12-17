// Package conditional answers HTTP conditional GET/HEAD requests (RFC 9110 section 13)
// before a handler does any expensive work.
//
// A handler derives a strong entity tag from every input that changes its response
// (a build ID, a content hash, a rendered year, …), not from the rendered bytes, and
// calls NotModified first. NotModified sets Cache-Control and ETag and, when the client's
// If-None-Match already holds that tag, answers 304 Not Modified so the handler can
// return without rendering or writing a body:
//
//	etag := conditional.ETagFromFields(buildID, post.Hash)
//	if conditional.NotModified(w, r, conditional.Policy{Scope: conditional.Public, MaxAge: time.Hour}, etag) {
//		return
//	}
//	render(w, post)
//
// Static files and in-memory documents with a modification time are better served with
// http.ServeContent, which evaluates every conditional header itself.
package conditional

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dustedcodes/go-pkg/security/digest"
)

// ErrInvalidETag indicates an opaque tag that is empty or contains a character not
// allowed by RFC 9110 section 8.8.3 (allowed: visible ASCII except '"').
var ErrInvalidETag = errors.New("conditional: invalid entity tag")

// ETag is a validated strong entity tag. The zero value is no tag: responses carry no
// ETag header and are never answered with 304.
type ETag struct {
	quoted string
}

// NewETag returns the strong entity tag "opaque". opaque must be non-empty visible ASCII
// without '"' (RFC 9110 etagc, excluding obs-text); otherwise NewETag returns the zero
// ETag and an error wrapping ErrInvalidETag that names the offending byte position
// but never echoes the value.
func NewETag(opaque string) (ETag, error) {
	if opaque == "" {
		return ETag{}, fmt.Errorf("%w: empty", ErrInvalidETag)
	}
	for i := range len(opaque) {
		if !isETagChar(opaque[i]) {
			return ETag{}, fmt.Errorf("%w: disallowed character at byte %d", ErrInvalidETag, i)
		}
	}
	return ETag{quoted: `"` + opaque + `"`}, nil
}

// ETagFromFields returns a strong entity tag whose opaque part is digest.Fields(fields...),
// the lowercase hex SHA-256 of the length-prefixed fields. Pass every input that changes
// the representation, so any change yields a new tag and distinct field lists never
// share one.
func ETagFromFields(fields ...string) ETag {
	return ETag{quoted: `"` + digest.Fields(fields...) + `"`}
}

// String returns the quoted entity tag as written in the ETag header, or "" for the zero
// ETag.
func (e ETag) String() string {
	return e.quoted
}

// IsZero reports whether e is the zero ETag (no tag).
func (e ETag) IsZero() bool {
	return e.quoted == ""
}

// Scope says which caches may store a response.
type Scope string

const (
	// NoStore forbids every cache from storing the response (Cache-Control: no-store).
	// It is the zero value, so a zero Policy never caches anything.
	NoStore Scope = ""
	// Public lets shared caches (CDNs, proxies) and browsers store the response.
	Public Scope = "public"
	// Private lets only the user's browser store the response, for per-user content.
	Private Scope = "private"
)

// Policy is the caching policy of a response. The zero value means no-store.
type Policy struct {
	// Scope says which caches may store the response. NoStore (the zero value), and any
	// value other than Public or Private, sends Cache-Control: no-store with no ETag and
	// never answers 304.
	Scope Scope
	// MaxAge is how long caches may reuse the response without revalidating it. It is
	// truncated to whole seconds, and values below one second (including negative ones)
	// send max-age=0, which makes caches revalidate on every use. Ignored for NoStore.
	MaxAge time.Duration
}

// cacheControl returns the Cache-Control value for p and whether p allows storing.
func (p Policy) cacheControl() (string, bool) {
	switch p.Scope {
	case Public, Private:
		seconds := max(int64(p.MaxAge/time.Second), 0)
		return string(p.Scope) + ", max-age=" + strconv.FormatInt(seconds, 10), true
	default:
		return "no-store", false
	}
}

// NotModified sets the caching headers of a response and reports whether it has
// already answered the request with 304 Not Modified, in which case the caller must not
// write anything else.
//
// It always sets Cache-Control from p. When p allows storing and etag is not zero, it
// also sets ETag, and for a GET or HEAD request whose If-None-Match matches etag
// (RFC 9110 section 13.1.2: weak comparison, so W/ prefixes are ignored, and "*"
// matches) it writes 304 and returns true. For a NoStore policy it deletes any ETag
// already set, so the response carries no validator. Other methods, a zero etag, and a
// malformed If-None-Match header never produce 304, and If-Modified-Since is not
// evaluated. Call it before writing the response status. A nil w or r returns false
// without doing anything.
//
// If the handler later fails, it must replace these headers itself (for example
// Cache-Control: no-store and no ETag) so an error response is never cached.
func NotModified(w http.ResponseWriter, r *http.Request, p Policy, etag ETag) bool {
	if w == nil || r == nil {
		return false
	}
	h := w.Header()
	cacheControl, store := p.cacheControl()
	h.Set("Cache-Control", cacheControl)
	if !store || etag.IsZero() {
		h.Del("ETag")
		return false
	}
	h.Set("ETag", etag.quoted)

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if !matches(r.Header.Values("If-None-Match"), etag.quoted) {
		return false
	}
	w.WriteHeader(http.StatusNotModified)
	return true
}

// matches reports whether an If-None-Match field (all of its header lines) matches the
// quoted strong tag etag under weak comparison. A malformed member stops the scan and
// counts as no match, so garbage never produces 304. Header size is bounded by the
// server's MaxHeaderBytes, so the scan is bounded too.
func matches(fieldValues []string, etag string) bool {
	for _, v := range fieldValues {
		if matchesLine(v, etag) {
			return true
		}
	}
	return false
}

// matchesLine scans one If-None-Match line: `*` on its own, or a comma-separated list
// of entity-tags (`"opaque"` or `W/"opaque"`) with optional whitespace and empty
// members. It tokenizes quoted strings instead of splitting on commas, because an opaque
// tag may itself contain a comma.
func matchesLine(s, etag string) bool {
	if strings.Trim(s, " \t") == "*" {
		return true
	}
	i := 0
	for {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == ',') {
			i++
		}
		if i == len(s) {
			return false
		}
		if s[i] == 'W' && i+1 < len(s) && s[i+1] == '/' {
			i += 2
		}
		if i == len(s) || s[i] != '"' {
			return false
		}
		start := i
		i++
		for i < len(s) && s[i] != '"' {
			if !isETagChar(s[i]) && s[i] < 0x80 { // allow obs-text from clients
				return false
			}
			i++
		}
		if i == len(s) {
			return false // unterminated tag
		}
		i++ // closing quote
		if s[start:i] == etag {
			return true
		}
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i < len(s) && s[i] != ',' {
			return false
		}
	}
}

// isETagChar reports whether c is a visible ASCII character other than '"'
// (RFC 9110 etagc without obs-text).
func isETagChar(c byte) bool {
	return c == 0x21 || (c >= 0x23 && c <= 0x7e)
}
