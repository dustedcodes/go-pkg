// Package atom provides Atom syndication feed generation (RFC 4287).
//
// Timestamps are time.Time values written in RFC 3339 format (with
// fractional seconds when the time has them) in the time's own location.
package atom

import (
	"encoding/xml"
	"errors"
	"fmt"
	"time"

	"github.com/dustedcodes/go-pkg/internal/xmlenc"
)

// ContentType is the standard HTTP Content-Type header for Atom 1.0 XML feeds.
const ContentType = "application/atom+xml; charset=utf-8"

// Standard Atom Link relation values (RFC 4287).
const (
	RelAlternate = "alternate"
	RelEnclosure = "enclosure"
	RelRelated   = "related"
	RelSelf      = "self"
	RelVia       = "via"
)

// optionalTime returns nil for the zero time, so the element is omitted.
func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// Link defines a reference from an entry or feed to a Web resource.
type Link struct {
	// Href is the IRI of the referenced resource (required).
	Href string `xml:"href,attr"`
	// Rel is the link relation type (see the Rel* constants).
	Rel string `xml:"rel,attr,omitempty"`
	// Type is the advisory MIME media type of the linked resource.
	Type string `xml:"type,attr,omitempty"`
	// HrefLang indicates the language of the referenced resource.
	HrefLang string `xml:"hreflang,attr,omitempty"`
	// Title conveys human-readable information about the link.
	Title string `xml:"title,attr,omitempty"`
	// Length is the advisory length of the linked resource in bytes.
	Length int64 `xml:"length,attr,omitempty"`
}

// NewLink creates a new Atom link.
func NewLink(href string) *Link {
	return &Link{Href: href}
}

// SetRel sets the rel attribute of the link (see RelAlternate, RelEnclosure, RelRelated, RelSelf, RelVia).
func (l *Link) SetRel(rel string) *Link {
	if l == nil {
		return nil
	}
	l.Rel = rel
	return l
}

// SetType indicates the media type of the resource.
func (l *Link) SetType(t string) *Link {
	if l == nil {
		return nil
	}
	l.Type = t
	return l
}

// SetHrefLang indicates the language of the referenced resource.
func (l *Link) SetHrefLang(lang string) *Link {
	if l == nil {
		return nil
	}
	l.HrefLang = lang
	return l
}

// SetTitle sets human-readable information about the link.
func (l *Link) SetTitle(title string) *Link {
	if l == nil {
		return nil
	}
	l.Title = title
	return l
}

// SetLength sets the length of the resource, in bytes.
func (l *Link) SetLength(length int64) *Link {
	if l == nil {
		return nil
	}
	l.Length = length
	return l
}

// Person describes a person, corporation, or similar entity in an Atom feed.
type Person struct {
	// Name conveys a human-readable name for the person (required).
	Name string `xml:"name"`
	// Email is an optional email address associated with the person.
	Email string `xml:"email,omitempty"`
	// URI is an optional IRI associated with the person (e.g., a homepage).
	URI string `xml:"uri,omitempty"`
}

// NewPerson creates a new Atom Person element.
func NewPerson(name string) *Person {
	return &Person{Name: name}
}

// SetEmail sets the email address of the person.
func (p *Person) SetEmail(email string) *Person {
	if p == nil {
		return nil
	}
	p.Email = email
	return p
}

// SetURI sets a homepage URI for the person.
func (p *Person) SetURI(uri string) *Person {
	if p == nil {
		return nil
	}
	p.URI = uri
	return p
}

// Category conveys information about a category associated with an entry or feed.
type Category struct {
	// Term identifies the category (required).
	Term string `xml:"term,attr"`
	// Scheme is an optional IRI identifying the categorization scheme.
	Scheme string `xml:"scheme,attr,omitempty"`
	// Label provides an optional human-readable label for display.
	Label string `xml:"label,attr,omitempty"`
}

// NewCategory creates a new Atom category.
func NewCategory(term string) *Category {
	return &Category{Term: term}
}

// SetScheme sets the categorization scheme via a URI.
func (c *Category) SetScheme(scheme string) *Category {
	if c == nil {
		return nil
	}
	c.Scheme = scheme
	return c
}

// SetLabel sets a human-readable label for display.
func (c *Category) SetLabel(label string) *Category {
	if c == nil {
		return nil
	}
	c.Label = label
	return c
}

// Generator identifies the agent used to generate a feed.
type Generator struct {
	// Text is the human-readable name of the generating agent (required).
	Text string `xml:",chardata"`
	// URI is an optional IRI for the generating agent.
	URI string `xml:"uri,attr,omitempty"`
	// Version is the optional version string of the generating agent.
	Version string `xml:"version,attr,omitempty"`
}

// NewGenerator creates a new Atom generator.
func NewGenerator(text string) *Generator {
	return &Generator{Text: text}
}

// SetURI sets the URI of the generating agent.
func (g *Generator) SetURI(uri string) *Generator {
	if g == nil {
		return nil
	}
	g.URI = uri
	return g
}

// SetVersion sets the version of the generating agent.
func (g *Generator) SetVersion(version string) *Generator {
	if g == nil {
		return nil
	}
	g.Version = version
	return g
}

// Source contains metadata from the source feed of a copied entry.
type Source struct {
	// ID is the permanent, universally unique identifier of the source feed (required).
	ID string `xml:"id"`
	// Title is the optional human-readable title of the source feed.
	Title string `xml:"title,omitempty"`
	// Updated is the optional time of the source feed's last update (omitted when nil).
	Updated *time.Time `xml:"updated,omitempty"`
}

// NewSource creates a new Atom source.
func NewSource(id string) *Source {
	return &Source{ID: id}
}

// SetTitle sets the human-readable title of the source.
func (s *Source) SetTitle(title string) *Source {
	if s == nil {
		return nil
	}
	s.Title = title
	return s
}

// SetUpdated sets the last time the source was modified.
// A zero time.Time clears the field so it is omitted from XML output.
func (s *Source) SetUpdated(updated time.Time) *Source {
	if s == nil {
		return nil
	}
	s.Updated = optionalTime(updated)
	return s
}

// Text represents an Atom text construct (plain text or escaped HTML).
type Text struct {
	// Type specifies the text representation: TypeText (or empty) or TypeHTML.
	Type string `xml:"type,attr,omitempty"`
	// Body holds the text content.
	Body string `xml:",chardata"`
}

// Text construct types supported by Text.Type. An empty Type means TypeText.
const (
	// TypeText marks plain text.
	TypeText = "text"
	// TypeHTML marks HTML that is escaped in the XML and rendered by the feed reader.
	TypeHTML = "html"
)

// NewText creates a new Atom text element of type 'text'.
func NewText(body string) *Text {
	return &Text{Type: TypeText, Body: body}
}

// NewHTML creates a new Atom text element of type 'html'.
func NewHTML(body string) *Text {
	return &Text{Type: TypeHTML, Body: body}
}

// Entry represents an individual entry within an Atom feed.
type Entry struct {
	// ID is a permanent, universally unique identifier for the entry (required).
	ID string `xml:"id"`
	// Title conveys a human-readable title for the entry (required).
	Title *Text `xml:"title"`
	// Updated is the time of the most recent significant update (required, non-zero).
	Updated time.Time `xml:"updated"`
	// Author identifies the author of the entry (recommended).
	Author *Person `xml:"author,omitempty"`
	// Content contains or links to the full content of the entry (recommended).
	Content *Text `xml:"content,omitempty"`
	// Links holds references associated with the entry (recommended).
	Links []*Link `xml:"link,omitempty"`
	// Summary conveys a short summary or excerpt of the entry (recommended).
	Summary *Text `xml:"summary,omitempty"`
	// Categories holds optional categories associated with the entry.
	Categories []*Category `xml:"category,omitempty"`
	// Contributors holds optional contributors to the entry.
	Contributors []*Person `xml:"contributor,omitempty"`
	// Published is the optional time of initial publication (omitted when nil).
	Published *time.Time `xml:"published,omitempty"`
	// Rights conveys optional copyright or licensing information for the entry.
	Rights *Text `xml:"rights,omitempty"`
	// Source preserves metadata from the origin feed if the entry was copied.
	Source *Source `xml:"source,omitempty"`
}

// NewEntry creates a new Atom entry.
func NewEntry(id string, title *Text, updated time.Time) *Entry {
	return &Entry{
		ID:      id,
		Title:   title,
		Updated: updated,
	}
}

// SetAuthor sets the author of the entry.
func (e *Entry) SetAuthor(author *Person) *Entry {
	if e == nil {
		return nil
	}
	e.Author = author
	return e
}

// SetContent sets the content of the entry.
func (e *Entry) SetContent(content *Text) *Entry {
	if e == nil {
		return nil
	}
	e.Content = content
	return e
}

// AddLink adds a link to the entry.
func (e *Entry) AddLink(link *Link) *Entry {
	if e == nil {
		return nil
	}
	e.Links = append(e.Links, link)
	return e
}

// SetSummary sets a summary of the entry.
func (e *Entry) SetSummary(summary *Text) *Entry {
	if e == nil {
		return nil
	}
	e.Summary = summary
	return e
}

// AddCategory adds a category to the entry.
func (e *Entry) AddCategory(category *Category) *Entry {
	if e == nil {
		return nil
	}
	e.Categories = append(e.Categories, category)
	return e
}

// AddContributor adds a contributor to the entry.
func (e *Entry) AddContributor(contributor *Person) *Entry {
	if e == nil {
		return nil
	}
	e.Contributors = append(e.Contributors, contributor)
	return e
}

// SetPublished sets the time the entry was published.
// A zero time.Time clears the field so it is omitted from XML output.
func (e *Entry) SetPublished(published time.Time) *Entry {
	if e == nil {
		return nil
	}
	e.Published = optionalTime(published)
	return e
}

// SetRights sets the rights of the entry.
func (e *Entry) SetRights(rights *Text) *Entry {
	if e == nil {
		return nil
	}
	e.Rights = rights
	return e
}

// SetSource sets the source of the entry.
func (e *Entry) SetSource(source *Source) *Entry {
	if e == nil {
		return nil
	}
	e.Source = source
	return e
}

// Feed represents a top-level Atom feed document.
type Feed struct {
	// XMLName fixes the root element to <feed> in the Atom namespace, so the
	// xmlns="http://www.w3.org/2005/Atom" attribute is always written.
	XMLName xml.Name `xml:"http://www.w3.org/2005/Atom feed"`
	// ID is a permanent, universally unique identifier for the feed (required).
	ID string `xml:"id"`
	// Title conveys a human-readable title for the feed (required).
	Title *Text `xml:"title"`
	// Updated is the time of the most recent significant update (required, non-zero).
	Updated time.Time `xml:"updated"`
	// Author identifies the author of the feed (strongly recommended).
	Author *Person `xml:"author,omitempty"`
	// Links holds references associated with the feed (strongly recommended).
	Links []*Link `xml:"link,omitempty"`
	// Categories holds optional categories associated with the feed.
	Categories []*Category `xml:"category,omitempty"`
	// Contributors holds optional contributors to the feed.
	Contributors []*Person `xml:"contributor,omitempty"`
	// Generator identifies the agent used to generate the feed.
	Generator *Generator `xml:"generator,omitempty"`
	// Icon is an optional IRI to a small square icon for the feed.
	Icon string `xml:"icon,omitempty"`
	// Logo is an optional IRI to a visual logo for the feed.
	Logo string `xml:"logo,omitempty"`
	// Rights conveys optional copyright or licensing information for the feed.
	Rights *Text `xml:"rights,omitempty"`
	// Subtitle conveys an optional human-readable subtitle for the feed.
	Subtitle *Text `xml:"subtitle,omitempty"`
	// Entries holds the individual entries in the feed.
	Entries []*Entry `xml:"entry,omitempty"`
}

// NewFeed creates a new Atom feed with the standard Atom namespace.
func NewFeed(id string, title *Text, updated time.Time) *Feed {
	return &Feed{
		ID:      id,
		Title:   title,
		Updated: updated,
	}
}

// SetAuthor sets the author of the feed.
func (f *Feed) SetAuthor(author *Person) *Feed {
	if f == nil {
		return nil
	}
	f.Author = author
	return f
}

// AddLink adds a link to the feed.
func (f *Feed) AddLink(link *Link) *Feed {
	if f == nil {
		return nil
	}
	f.Links = append(f.Links, link)
	return f
}

// AddCategory adds a category to the feed.
func (f *Feed) AddCategory(category *Category) *Feed {
	if f == nil {
		return nil
	}
	f.Categories = append(f.Categories, category)
	return f
}

// AddContributor adds a contributor to the feed.
func (f *Feed) AddContributor(contributor *Person) *Feed {
	if f == nil {
		return nil
	}
	f.Contributors = append(f.Contributors, contributor)
	return f
}

// SetGenerator sets the generator of the feed.
func (f *Feed) SetGenerator(generator *Generator) *Feed {
	if f == nil {
		return nil
	}
	f.Generator = generator
	return f
}

// SetIcon sets the icon of the feed.
func (f *Feed) SetIcon(icon string) *Feed {
	if f == nil {
		return nil
	}
	f.Icon = icon
	return f
}

// SetLogo sets the logo of the feed.
func (f *Feed) SetLogo(logo string) *Feed {
	if f == nil {
		return nil
	}
	f.Logo = logo
	return f
}

// SetRights sets the rights of the feed.
func (f *Feed) SetRights(rights *Text) *Feed {
	if f == nil {
		return nil
	}
	f.Rights = rights
	return f
}

// SetSubtitle sets the subtitle of the feed.
func (f *Feed) SetSubtitle(subtitle *Text) *Feed {
	if f == nil {
		return nil
	}
	f.Subtitle = subtitle
	return f
}

// AddEntry adds an entry to the feed.
func (f *Feed) AddEntry(entry *Entry) *Feed {
	if f == nil {
		return nil
	}
	f.Entries = append(f.Entries, entry)
	return f
}

// XMLOptions configures XML serialization for Feed.ToXML.
// The zero value produces compact XML prefixed with the standard XML declaration header.
type XMLOptions struct {
	// Indent formats the XML output with two-space indentation when true.
	Indent bool
	// OmitHeader omits the leading <?xml version="1.0" encoding="UTF-8"?> declaration when true.
	OmitHeader bool
}

var (
	// ErrEncode is returned by ToXML when the Atom feed cannot be encoded as XML.
	ErrEncode = errors.New("atom: failed encoding XML")
	// ErrUninitialized is returned by ToXML when called on a nil Feed.
	ErrUninitialized = errors.New("atom: feed is nil")
	// ErrInvalid is returned by ToXML when the feed lacks an element RFC 4287
	// requires or holds a malformed value. The error message names the field,
	// e.g. "atom: invalid feed: feed.entries[2].id is required".
	ErrInvalid = errors.New("atom: invalid feed")
)

// ToXML validates the feed against the requirements of RFC 4287 and returns
// its XML representation. It returns an error wrapping ErrInvalid, naming the
// offending field, instead of producing a feed that readers would reject, and
// ErrUninitialized when f is nil. The feed is never modified.
func (f *Feed) ToXML(opts XMLOptions) ([]byte, error) {
	if f == nil {
		return nil, ErrUninitialized
	}
	if err := f.validate(); err != nil {
		return nil, err
	}
	data, err := xmlenc.Marshal(f, opts.Indent, !opts.OmitHeader)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEncode, err)
	}
	return data, nil
}
