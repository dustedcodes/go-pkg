// Package rss provides RSS 2.0 feed generation.
package rss

import (
	"encoding/xml"
	"errors"
	"fmt"
	"time"
)

const (
	// ContentType is the standard HTTP Content-Type header for RSS 2.0 XML feeds.
	ContentType = "application/rss+xml; charset=utf-8"

	// TimeFormat is the RFC 1123Z date-time layout used by RSS 2.0 feeds.
	TimeFormat = time.RFC1123Z

	defaultRSSVersion = "2.0"
)

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(TimeFormat)
}

func formatContact(email, name string) string {
	if email == "" {
		return ""
	}
	if name != "" {
		return email + " (" + name + ")"
	}
	return email
}

// Image specifies a GIF, JPEG, or PNG image that can be displayed with an RSS channel.
type Image struct {
	// URL is the URL of the GIF, JPEG, or PNG image representing the channel (required).
	URL string `xml:"url"`
	// Title describes the image and is used in the HTML alt attribute (required).
	Title string `xml:"title"`
	// Link is the URL of the site linked when the image is rendered (required).
	Link string `xml:"link"`
	// Width is the optional width of the image in pixels.
	Width int `xml:"width,omitempty"`
	// Height is the optional height of the image in pixels.
	Height int `xml:"height,omitempty"`
	// Description contains optional text for the title attribute of the image link.
	Description string `xml:"description,omitempty"`
}

// NewImage creates a new RSS channel image with the required url, title, and link.
func NewImage(url, title, link string) *Image {
	return &Image{
		URL:   url,
		Title: title,
		Link:  link,
	}
}

// SetWidth specifies the width of the image in pixels.
func (i *Image) SetWidth(width int) *Image {
	if i == nil {
		return nil
	}
	i.Width = width
	return i
}

// SetHeight specifies the height of the image in pixels.
func (i *Image) SetHeight(height int) *Image {
	if i == nil {
		return nil
	}
	i.Height = height
	return i
}

// SetDescription specifies the text included in the title attribute of the image link.
func (i *Image) SetDescription(description string) *Image {
	if i == nil {
		return nil
	}
	i.Description = description
	return i
}

// GUID uniquely identifies an RSS item.
type GUID struct {
	// IsPermaLink indicates whether Value is a permanent URL to the item.
	IsPermaLink bool `xml:"isPermaLink,attr"`
	// Value is the unique identifier string.
	Value string `xml:",chardata"`
}

// Enclosure describes a media object attached to an RSS item.
type Enclosure struct {
	// URL locates the enclosed media object.
	URL string `xml:"url,attr"`
	// Length is the size of the media object in bytes.
	Length int64 `xml:"length,attr"`
	// MIMEType is the standard MIME media type of the enclosed object.
	MIMEType string `xml:"type,attr"`
}

// Category includes an item or channel in a categorization taxonomy.
type Category struct {
	// Domain is an optional string identifying the categorization taxonomy.
	Domain string `xml:"domain,attr,omitempty"`
	// Value is the category name.
	Value string `xml:",chardata"`
}

// Item represents a single entry in an RSS channel.
type Item struct {
	// Title is the title of the item.
	Title string `xml:"title,omitempty"`
	// Description is the synopsis or full body of the item.
	Description string `xml:"description,omitempty"`
	// Link is the optional URL of the item.
	Link string `xml:"link,omitempty"`
	// Author is the optional email address (and optional name) of the item's author.
	Author string `xml:"author,omitempty"`
	// Comments is the optional URL of a comments page for the item.
	Comments string `xml:"comments,omitempty"`
	// PubDate is the optional RFC 1123Z publication timestamp of the item.
	PubDate string `xml:"pubDate,omitempty"`
	// GUID uniquely identifies the item.
	GUID *GUID `xml:"guid,omitempty"`
	// Enclosure describes an optional media object attached to the item.
	Enclosure *Enclosure `xml:"enclosure,omitempty"`
	// Categories lists optional taxonomy categories for the item.
	Categories []Category `xml:"category,omitempty"`
}

// SetTitle sets the title of the item.
func (i *Item) SetTitle(title string) *Item {
	if i == nil {
		return nil
	}
	i.Title = title
	return i
}

// SetDescription sets the item synopsis.
func (i *Item) SetDescription(description string) *Item {
	if i == nil {
		return nil
	}
	i.Description = description
	return i
}

// SetLink sets the URL of the item.
func (i *Item) SetLink(link string) *Item {
	if i == nil {
		return nil
	}
	i.Link = link
	return i
}

// NewItem creates a new RSS item. RSS 2.0 requires at least one of title or
// description; pass "" for the one you don't need.
func NewItem(title, description string) *Item {
	return &Item{
		Title:       title,
		Description: description,
	}
}

// SetAuthor sets the email address (and optional name) of the author of the item.
// If email is empty, Author is cleared to avoid emitting malformed RFC 822 values.
func (i *Item) SetAuthor(email, name string) *Item {
	if i == nil {
		return nil
	}
	i.Author = formatContact(email, name)
	return i
}

// SetComments sets the URL of a page for comments relating to the item.
func (i *Item) SetComments(comments string) *Item {
	if i == nil {
		return nil
	}
	i.Comments = comments
	return i
}

// SetGUID sets a string that uniquely identifies the item.
func (i *Item) SetGUID(value string, isPermaLink bool) *Item {
	if i == nil {
		return nil
	}
	i.GUID = &GUID{
		Value:       value,
		IsPermaLink: isPermaLink,
	}
	return i
}

// SetEnclosure describes a media object that is attached to the item.
func (i *Item) SetEnclosure(url string, length int64, mimeType string) *Item {
	if i == nil {
		return nil
	}
	i.Enclosure = &Enclosure{
		URL:      url,
		Length:   length,
		MIMEType: mimeType,
	}
	return i
}

// SetPubDate indicates when the item was published, formatted in pubDate's location
// (pass t.UTC() or t.In(loc) to choose a timezone). A zero time.Time clears PubDate.
func (i *Item) SetPubDate(pubDate time.Time) *Item {
	if i == nil {
		return nil
	}
	i.PubDate = formatTime(pubDate)
	return i
}

// AddCategory includes the item in a category with an optional taxonomy domain.
func (i *Item) AddCategory(value, domain string) *Item {
	if i == nil {
		return nil
	}
	i.Categories = append(i.Categories, Category{
		Domain: domain,
		Value:  value,
	})
	return i
}

// Channel represents an RSS 2.0 channel.
type Channel struct {
	// Title is the name of the channel (required).
	Title string `xml:"title"`
	// Link is the URL of the website corresponding to the channel (required).
	Link string `xml:"link"`
	// Description describes the channel (required).
	Description string `xml:"description"`
	// Language is the optional language tag the channel is written in.
	Language string `xml:"language,omitempty"`
	// Copyright is the optional copyright notice for channel content.
	Copyright string `xml:"copyright,omitempty"`
	// ManagingEditor is the optional editorial contact email (and name).
	ManagingEditor string `xml:"managingEditor,omitempty"`
	// WebMaster is the optional technical contact email (and name).
	WebMaster string `xml:"webMaster,omitempty"`
	// PubDate is the optional RFC 1123Z publication timestamp for the channel.
	PubDate string `xml:"pubDate,omitempty"`
	// LastBuildDate is the optional RFC 1123Z timestamp of the last content change.
	LastBuildDate string `xml:"lastBuildDate,omitempty"`
	// Generator identifies the program used to generate the channel.
	Generator string `xml:"generator,omitempty"`
	// Docs is an optional URL pointing to documentation for the RSS format used.
	Docs string `xml:"docs,omitempty"`
	// Categories lists optional taxonomy categories for the channel.
	Categories []Category `xml:"category,omitempty"`
	// TTL is the optional cache time-to-live in minutes.
	TTL int `xml:"ttl,omitempty"`
	// Image is an optional image displayed with the channel.
	Image *Image `xml:"image,omitempty"`
	// Items holds the items published in the channel.
	Items []*Item `xml:"item,omitempty"`
}

// NewChannel creates a new RSS channel.
func NewChannel(title, link, description string) *Channel {
	return &Channel{
		Title:       title,
		Link:        link,
		Description: description,
	}
}

// SetLanguage sets the language the channel is written in.
func (c *Channel) SetLanguage(language string) *Channel {
	if c == nil {
		return nil
	}
	c.Language = language
	return c
}

// SetCopyright sets the copyright notice for content in the channel.
func (c *Channel) SetCopyright(copyright string) *Channel {
	if c == nil {
		return nil
	}
	c.Copyright = copyright
	return c
}

// SetManagingEditor sets the email address for the person responsible for editorial content.
// If email is empty, ManagingEditor is cleared.
func (c *Channel) SetManagingEditor(email, name string) *Channel {
	if c == nil {
		return nil
	}
	c.ManagingEditor = formatContact(email, name)
	return c
}

// SetWebMaster sets the email address for the person responsible for technical issues.
// If email is empty, WebMaster is cleared.
func (c *Channel) SetWebMaster(email, name string) *Channel {
	if c == nil {
		return nil
	}
	c.WebMaster = formatContact(email, name)
	return c
}

// SetPubDate indicates when the channel was last updated, formatted in pubDate's location.
// A zero time.Time clears PubDate.
func (c *Channel) SetPubDate(pubDate time.Time) *Channel {
	if c == nil {
		return nil
	}
	c.PubDate = formatTime(pubDate)
	return c
}

// SetLastBuildDate indicates the last time the content of the channel changed,
// formatted in lastBuildDate's location. A zero time.Time clears LastBuildDate.
func (c *Channel) SetLastBuildDate(lastBuildDate time.Time) *Channel {
	if c == nil {
		return nil
	}
	c.LastBuildDate = formatTime(lastBuildDate)
	return c
}

// SetGenerator indicates the program used to generate the channel.
func (c *Channel) SetGenerator(generator string) *Channel {
	if c == nil {
		return nil
	}
	c.Generator = generator
	return c
}

// SetDocs indicates the documentation of the format used in the RSS file.
func (c *Channel) SetDocs(docs string) *Channel {
	if c == nil {
		return nil
	}
	c.Docs = docs
	return c
}

// AddCategory appends a category with an optional taxonomy domain to the channel.
func (c *Channel) AddCategory(value, domain string) *Channel {
	if c == nil {
		return nil
	}
	c.Categories = append(c.Categories, Category{
		Domain: domain,
		Value:  value,
	})
	return c
}

// SetTTL specifies the number of minutes a channel can be cached before refreshing.
func (c *Channel) SetTTL(ttl int) *Channel {
	if c == nil {
		return nil
	}
	c.TTL = ttl
	return c
}

// SetImage specifies an image that can be displayed with the channel.
func (c *Channel) SetImage(image *Image) *Channel {
	if c == nil {
		return nil
	}
	c.Image = image
	return c
}

// AddItem adds an item to the channel.
func (c *Channel) AddItem(item *Item) *Channel {
	if c == nil {
		return nil
	}
	c.Items = append(c.Items, item)
	return c
}

// Feed represents a top-level RSS 2.0 document.
type Feed struct {
	// XMLName sets the root XML element name to <rss>.
	XMLName xml.Name `xml:"rss"`
	// Version specifies the RSS version attribute (defaults to "2.0" when empty).
	Version string `xml:"version,attr"`
	// Channel holds the channel metadata and items for the feed.
	Channel *Channel `xml:"channel"`
}

// NewFeed creates a new RSS 2.0 feed.
func NewFeed(channel *Channel) *Feed {
	return &Feed{
		Version: defaultRSSVersion,
		Channel: channel,
	}
}

// XMLOptions configures XML serialization for Feed.ToXML.
// The zero value produces compact XML prefixed with the standard XML declaration header.
type XMLOptions struct {
	// Indent formats the XML output with two-space indentation when true.
	Indent bool
	// OmitHeader omits the leading <?xml version="1.0" encoding="UTF-8"?> declaration when true.
	OmitHeader bool
}

func (f *Feed) toXML(indent bool) ([]byte, error) {
	feedCopy := *f
	if feedCopy.Version == "" {
		feedCopy.Version = defaultRSSVersion
	}
	if indent {
		return xml.MarshalIndent(&feedCopy, "", "  ")
	}
	return xml.Marshal(&feedCopy)
}

var (
	// ErrEncode is returned by ToXML when the RSS feed cannot be encoded as XML.
	ErrEncode = errors.New("rss: failed encoding XML")
	// ErrUninitialized is returned by ToXML when called on a nil Feed.
	ErrUninitialized = errors.New("rss: feed is nil")
)

// ToXML returns the XML representation of the RSS feed.
// If f.Version is empty, it defaults to "2.0" without mutating f.
// Returns ErrUninitialized when f is nil.
func (f *Feed) ToXML(opts XMLOptions) ([]byte, error) {
	if f == nil {
		return nil, ErrUninitialized
	}
	data, err := f.toXML(opts.Indent)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEncode, err)
	}
	if !opts.OmitHeader {
		return append([]byte(xml.Header), data...), nil
	}
	return data, nil
}
