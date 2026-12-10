// Package sitemap provides XML sitemap generation (sitemaps.org protocol 0.9):
// URLSet for a sitemap of pages and Index for a sitemap index that lists
// several sitemaps, for sites with more than MaxURLs pages.
package sitemap

import (
	"encoding/xml"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/dustedcodes/go-pkg/internal/xmlenc"
)

// ContentType is the standard HTTP Content-Type header for XML sitemaps.
const ContentType = "application/xml; charset=utf-8"

// Limits from the sitemaps.org protocol. A URLSet or Index beyond either
// limit is ignored by search engines, so ToXML refuses it with ErrTooLarge.
const (
	// MaxURLs is the maximum number of entries in one URLSet or Index.
	MaxURLs = 50_000
	// MaxBytes is the maximum size of one uncompressed sitemap file (50 MiB).
	MaxBytes = 50 * 1024 * 1024
)

// ChangeFreq hints how frequently a page is likely to change.
type ChangeFreq string

// Standard sitemap changefreq values.
const (
	ChangeFreqAlways  ChangeFreq = "always"
	ChangeFreqHourly  ChangeFreq = "hourly"
	ChangeFreqDaily   ChangeFreq = "daily"
	ChangeFreqWeekly  ChangeFreq = "weekly"
	ChangeFreqMonthly ChangeFreq = "monthly"
	ChangeFreqYearly  ChangeFreq = "yearly"
	ChangeFreqNever   ChangeFreq = "never"
)

var (
	// ErrEncode is returned by ToXML when the sitemap cannot be encoded as XML.
	ErrEncode = errors.New("sitemap: failed encoding XML")
	// ErrUninitialized is returned by ToXML when called on a nil URLSet or Index.
	ErrUninitialized = errors.New("sitemap: urlset or index is nil")
	// ErrInvalid is returned by ToXML when an entry breaks the sitemaps.org
	// protocol. The error message names the field, e.g.
	// "sitemap: invalid sitemap: urls[3].loc must be an absolute http or https URL".
	ErrInvalid = errors.New("sitemap: invalid sitemap")
	// ErrTooLarge is returned by ToXML when a URLSet or Index has more than
	// MaxURLs entries or encodes to more than MaxBytes. Split it into several
	// sitemaps and list them in an Index.
	ErrTooLarge = errors.New("sitemap: exceeds the sitemaps.org size limits")
)

// optionalTime returns nil for the zero time, so the element is omitted.
func optionalTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// URL represents a single <url> entry in a sitemap.
type URL struct {
	// Loc is the absolute http or https URL of the page (required, under 2048 characters).
	Loc string `xml:"loc"`
	// LastMod is the optional time the page last changed (omitted when nil),
	// written in RFC 3339 format.
	LastMod *time.Time `xml:"lastmod,omitempty"`
	// ChangeFreq hints how frequently the page is likely to change (omitted when empty).
	ChangeFreq ChangeFreq `xml:"changefreq,omitempty"`
	// Priority is the page's priority relative to the site's other pages, from
	// 0.0 to 1.0 in steps of 0.1 (omitted when nil).
	Priority *float64 `xml:"priority,omitempty"`
}

// NewURL creates a new sitemap URL entry.
func NewURL(loc string) *URL {
	return &URL{Loc: loc}
}

// SetLastMod sets the time the page last changed.
// A zero time.Time clears LastMod so it is omitted from XML output.
func (u *URL) SetLastMod(lastMod time.Time) *URL {
	if u == nil {
		return nil
	}
	u.LastMod = optionalTime(lastMod)
	return u
}

// SetChangeFreq sets the change frequency of the URL (one of the ChangeFreq* constants).
func (u *URL) SetChangeFreq(changeFreq ChangeFreq) *URL {
	if u == nil {
		return nil
	}
	u.ChangeFreq = changeFreq
	return u
}

// SetPriority sets the priority of the URL, clamped to [0.0, 1.0] and rounded
// to one decimal place. NaN and +/-Inf clear Priority so it is omitted.
func (u *URL) SetPriority(priority float64) *URL {
	if u == nil {
		return nil
	}
	if math.IsNaN(priority) || math.IsInf(priority, 0) {
		u.Priority = nil
		return u
	}
	p := math.Round(min(max(priority, 0.0), 1.0)*10) / 10
	u.Priority = &p
	return u
}

// URLSet represents the root <urlset> element of an XML sitemap.
type URLSet struct {
	// XMLName fixes the root element to <urlset> in the sitemap namespace, so
	// the xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" attribute is always written.
	XMLName xml.Name `xml:"http://www.sitemaps.org/schemas/sitemap/0.9 urlset"`
	// URLs holds the <url> entries in the sitemap (at most MaxURLs).
	URLs []*URL `xml:"url"`
}

// NewURLSet creates a new, empty URLSet.
func NewURLSet() *URLSet {
	return &URLSet{}
}

// AddURL appends a URL entry to the URLSet.
func (u *URLSet) AddURL(entry *URL) *URLSet {
	if u == nil {
		return nil
	}
	u.URLs = append(u.URLs, entry)
	return u
}

// XMLOptions configures XML serialization for URLSet.ToXML and Index.ToXML.
// The zero value produces compact XML prefixed with the standard XML declaration header.
type XMLOptions struct {
	// Indent formats the XML output with two-space indentation when true.
	Indent bool
	// OmitHeader omits the leading <?xml version="1.0" encoding="UTF-8"?> declaration when true.
	OmitHeader bool
}

// ToXML validates the sitemap and returns its XML representation. It returns
// an error wrapping ErrInvalid, naming the offending entry, ErrTooLarge when
// the sitemap has more than MaxURLs entries or encodes to more than MaxBytes,
// and ErrUninitialized when u is nil. The URLSet is never modified.
func (u *URLSet) ToXML(opts XMLOptions) ([]byte, error) {
	if u == nil {
		return nil, ErrUninitialized
	}
	return encode(u, len(u.URLs), u.validate, opts)
}

// Sitemap is one <sitemap> entry in an Index, pointing to a sitemap file.
type Sitemap struct {
	// Loc is the absolute http or https URL of the sitemap file (required, under 2048 characters).
	Loc string `xml:"loc"`
	// LastMod is the optional time the sitemap file last changed (omitted when nil).
	LastMod *time.Time `xml:"lastmod,omitempty"`
}

// NewSitemap creates a new sitemap index entry.
func NewSitemap(loc string) *Sitemap {
	return &Sitemap{Loc: loc}
}

// SetLastMod sets the time the sitemap file last changed.
// A zero time.Time clears LastMod so it is omitted from XML output.
func (s *Sitemap) SetLastMod(lastMod time.Time) *Sitemap {
	if s == nil {
		return nil
	}
	s.LastMod = optionalTime(lastMod)
	return s
}

// Index represents the root <sitemapindex> element of a sitemap index, which
// lists several sitemap files.
type Index struct {
	// XMLName fixes the root element to <sitemapindex> in the sitemap namespace.
	XMLName xml.Name `xml:"http://www.sitemaps.org/schemas/sitemap/0.9 sitemapindex"`
	// Sitemaps holds the <sitemap> entries in the index (at most MaxURLs).
	Sitemaps []*Sitemap `xml:"sitemap"`
}

// NewIndex creates a new, empty sitemap Index.
func NewIndex() *Index {
	return &Index{}
}

// AddSitemap appends a sitemap entry to the Index.
func (i *Index) AddSitemap(entry *Sitemap) *Index {
	if i == nil {
		return nil
	}
	i.Sitemaps = append(i.Sitemaps, entry)
	return i
}

// ToXML validates the index and returns its XML representation, with the
// same errors and limits as URLSet.ToXML. The Index is never modified.
func (i *Index) ToXML(opts XMLOptions) ([]byte, error) {
	if i == nil {
		return nil, ErrUninitialized
	}
	return encode(i, len(i.Sitemaps), i.validate, opts)
}

// encode applies the size limits and validation shared by URLSet and Index.
func encode(v any, entries int, validate func() error, opts XMLOptions) ([]byte, error) {
	if entries > MaxURLs {
		return nil, fmt.Errorf("%w: %d entries, the limit is %d", ErrTooLarge, entries, MaxURLs)
	}
	if err := validate(); err != nil {
		return nil, err
	}
	data, err := xmlenc.Marshal(v, opts.Indent, !opts.OmitHeader)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEncode, err)
	}
	if len(data) > MaxBytes {
		return nil, fmt.Errorf("%w: %d bytes, the limit is %d", ErrTooLarge, len(data), MaxBytes)
	}
	return data, nil
}
