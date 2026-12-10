package atom

import (
	"fmt"
	"strings"
	"time"
)

// checker records the first RFC 4287 violation found while walking a feed.
type checker struct {
	err error
}

func (c *checker) failf(format string, args ...any) {
	if c.err == nil {
		c.err = fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
	}
}

// required reports a missing value; whitespace-only counts as missing.
func (c *checker) required(path, value string) {
	if strings.TrimSpace(value) == "" {
		c.failf("%s is required", path)
	}
}

// date checks an RFC 3339 timestamp; an empty value is only allowed when optional.
func (c *checker) date(path, value string, required bool) {
	if value == "" {
		if required {
			c.failf("%s is required", path)
		}
		return
	}
	t, err := time.Parse(time.RFC3339, value)
	switch {
	case err != nil:
		c.failf("%s must be an RFC 3339 timestamp", path)
	case t.IsZero():
		c.failf("%s must not be the zero time", path)
	}
}

func (c *checker) text(path string, t *Text, required bool) {
	if t == nil {
		if required {
			c.failf("%s is required", path)
		}
		return
	}
	switch t.Type {
	case "", TypeText, TypeHTML:
	default:
		c.failf("%s.type must be %q or %q", path, TypeText, TypeHTML)
	}
}

func (c *checker) person(path string, p *Person) {
	if p == nil {
		c.failf("%s is nil", path)
		return
	}
	c.required(path+".name", p.Name)
}

func (c *checker) people(path string, ps []*Person) {
	for i, p := range ps {
		c.person(fmt.Sprintf("%s[%d]", path, i), p)
	}
}

func (c *checker) links(path string, ls []*Link) {
	for i, l := range ls {
		lp := fmt.Sprintf("%s[%d]", path, i)
		if l == nil {
			c.failf("%s is nil", lp)
			continue
		}
		c.required(lp+".href", l.Href)
		if l.Length < 0 {
			c.failf("%s.length must not be negative", lp)
		}
	}
}

func (c *checker) categories(path string, cs []*Category) {
	for i, cat := range cs {
		cp := fmt.Sprintf("%s[%d]", path, i)
		if cat == nil {
			c.failf("%s is nil", cp)
			continue
		}
		c.required(cp+".term", cat.Term)
	}
}

// hasAlternateLink reports whether ls contains a link with rel="alternate",
// which is also the meaning of a link without rel (RFC 4287 section 4.2.7.2).
func hasAlternateLink(ls []*Link) bool {
	for _, l := range ls {
		if l != nil && (l.Rel == "" || l.Rel == RelAlternate) {
			return true
		}
	}
	return false
}

func (c *checker) entry(path string, e *Entry, feedHasAuthor bool) {
	if e == nil {
		c.failf("%s is nil", path)
		return
	}
	c.required(path+".id", e.ID)
	c.text(path+".title", e.Title, true)
	c.date(path+".updated", e.Updated, true)
	c.date(path+".published", e.Published, false)
	switch {
	case e.Author != nil:
		c.person(path+".author", e.Author)
	case !feedHasAuthor:
		c.failf("%s.author is required when the feed has no author", path)
	}
	c.people(path+".contributors", e.Contributors)
	c.text(path+".content", e.Content, false)
	if e.Content == nil && !hasAlternateLink(e.Links) {
		c.failf("%s needs content or a link with rel=%q", path, RelAlternate)
	}
	c.links(path+".links", e.Links)
	c.text(path+".summary", e.Summary, false)
	c.text(path+".rights", e.Rights, false)
	c.categories(path+".categories", e.Categories)
	if e.Source != nil {
		c.required(path+".source.id", e.Source.ID)
		c.date(path+".source.updated", e.Source.Updated, false)
	}
}

// validate checks the elements RFC 4287 requires: id, title and updated on
// the feed and every entry, an author on the feed or on every entry, content
// or an alternate link on every entry, href on links, name on people and term
// on categories. Timestamps must be non-zero RFC 3339 values.
func (f *Feed) validate() error {
	var c checker
	c.required("feed.id", f.ID)
	c.text("feed.title", f.Title, true)
	c.date("feed.updated", f.Updated, true)
	if f.Author != nil {
		c.person("feed.author", f.Author)
	}
	c.people("feed.contributors", f.Contributors)
	c.links("feed.links", f.Links)
	c.categories("feed.categories", f.Categories)
	c.text("feed.subtitle", f.Subtitle, false)
	c.text("feed.rights", f.Rights, false)
	for i, e := range f.Entries {
		c.entry(fmt.Sprintf("feed.entries[%d]", i), e, f.Author != nil)
	}
	return c.err
}
