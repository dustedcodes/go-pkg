// Package sitemap provides XML sitemap generation (sitemaps.org 0.9).
package sitemap

import (
	"encoding/xml"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"
)

// ContentType is the standard HTTP Content-Type header for XML sitemaps.
const ContentType = "application/xml; charset=utf-8"

const defaultSitemapXMLNS = "http://www.sitemaps.org/schemas/sitemap/0.9"

// Standard sitemap changefreq directive values.
const (
	ChangeFreqAlways  = "always"
	ChangeFreqHourly  = "hourly"
	ChangeFreqDaily   = "daily"
	ChangeFreqWeekly  = "weekly"
	ChangeFreqMonthly = "monthly"
	ChangeFreqYearly  = "yearly"
	ChangeFreqNever   = "never"
)

// URL represents a single <url> entry in a sitemap.
type URL struct {
	// Loc is the absolute URL of the page (required).
	Loc string `xml:"loc"`
	// LastMod is the optional last modification date formatted as YYYY-MM-DD.
	LastMod string `xml:"lastmod,omitempty"`
	// ChangeFreq hints how frequently the page is likely to change (see ChangeFreq* constants).
	ChangeFreq string `xml:"changefreq,omitempty"`
	// Priority indicates the relative priority of this URL ("0.0" to "1.0").
	Priority string `xml:"priority,omitempty"`
}

// NewURL creates a new sitemap URL entry.
func NewURL(loc string) *URL {
	return &URL{Loc: loc}
}

// SetLastMod sets the last modification date of the URL (YYYY-MM-DD).
// A zero time.Time clears LastMod so it is omitted from XML output.
func (u *URL) SetLastMod(lastMod time.Time) *URL {
	if u == nil {
		return nil
	}
	if lastMod.IsZero() {
		u.LastMod = ""
	} else {
		u.LastMod = lastMod.Format(time.DateOnly)
	}
	return u
}

// SetChangeFreq sets the change frequency of the URL.
// Use the ChangeFreq* constants (ChangeFreqAlways through ChangeFreqNever).
func (u *URL) SetChangeFreq(changeFreq string) *URL {
	if u == nil {
		return nil
	}
	u.ChangeFreq = changeFreq
	return u
}

// SetPriority sets the priority of the URL from a float64 clamped to [0.0, 1.0].
// NaN and +/-Inf clear Priority so it is omitted from XML output.
func (u *URL) SetPriority(priority float64) *URL {
	if u == nil {
		return nil
	}
	if math.IsNaN(priority) || math.IsInf(priority, 0) {
		u.Priority = ""
		return u
	}
	clamped := min(max(priority, 0.0), 1.0)
	u.Priority = strconv.FormatFloat(clamped, 'f', 1, 64)
	return u
}

// URLSet represents the root <urlset> element of an XML sitemap.
type URLSet struct {
	// XMLName sets the root XML element name to <urlset>.
	XMLName xml.Name `xml:"urlset"`
	// XMLNS sets the sitemap XML namespace (defaults to "http://www.sitemaps.org/schemas/sitemap/0.9" when empty).
	XMLNS string `xml:"xmlns,attr"`
	// URLs holds the <url> entries in the sitemap.
	URLs []*URL `xml:"url"`
}

// NewURLSet creates a new URLSet with the standard Sitemap namespace.
func NewURLSet() *URLSet {
	return &URLSet{XMLNS: defaultSitemapXMLNS}
}

// AddURL appends a URL entry to the URLSet.
func (u *URLSet) AddURL(url *URL) *URLSet {
	if u == nil {
		return nil
	}
	u.URLs = append(u.URLs, url)
	return u
}

// XMLOptions configures XML serialization for URLSet.ToXML.
// The zero value produces compact XML prefixed with the standard XML declaration header.
type XMLOptions struct {
	// Indent formats the XML output with two-space indentation when true.
	Indent bool
	// OmitHeader omits the leading <?xml version="1.0" encoding="UTF-8"?> declaration when true.
	OmitHeader bool
}

func (u *URLSet) toXML(indent bool) ([]byte, error) {
	setCopy := *u
	if setCopy.XMLNS == "" {
		setCopy.XMLNS = defaultSitemapXMLNS
	}
	if indent {
		return xml.MarshalIndent(&setCopy, "", "  ")
	}
	return xml.Marshal(&setCopy)
}

var (
	// ErrEncode is returned by ToXML when the sitemap cannot be encoded as XML.
	ErrEncode = errors.New("sitemap: failed encoding XML")
	// ErrUninitialized is returned by ToXML when called on a nil URLSet.
	ErrUninitialized = errors.New("sitemap: urlset is nil")
)

// ToXML returns the XML representation of the sitemap.
// If u.XMLNS is empty, it defaults to "http://www.sitemaps.org/schemas/sitemap/0.9" without mutating u.
// Returns ErrUninitialized when u is nil.
func (u *URLSet) ToXML(opts XMLOptions) ([]byte, error) {
	if u == nil {
		return nil, ErrUninitialized
	}
	data, err := u.toXML(opts.Indent)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEncode, err)
	}
	if !opts.OmitHeader {
		return append([]byte(xml.Header), data...), nil
	}
	return data, nil
}
