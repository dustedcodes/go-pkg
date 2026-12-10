package rss

import (
	"fmt"
	"strings"
)

// Maximum channel image size allowed by the RSS 2.0 specification.
const (
	maxImageWidth  = 144
	maxImageHeight = 400
)

// checker records the first RSS 2.0 violation found while walking a feed.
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

// contact checks an optional "email" or "email (name)" value.
func (c *checker) contact(path, value string) {
	if value == "" {
		return
	}
	email, _, _ := strings.Cut(value, " ")
	if !strings.Contains(email, "@") {
		c.failf("%s must start with an email address", path)
	}
}

func (c *checker) categories(path string, cs []Category) {
	for i, cat := range cs {
		c.required(fmt.Sprintf("%s[%d].value", path, i), cat.Value)
	}
}

func (c *checker) image(path string, img *Image) {
	if img == nil {
		return
	}
	c.required(path+".url", img.URL)
	c.required(path+".title", img.Title)
	c.required(path+".link", img.Link)
	if img.Width < 0 || img.Width > maxImageWidth {
		c.failf("%s.width must be between 0 and %d", path, maxImageWidth)
	}
	if img.Height < 0 || img.Height > maxImageHeight {
		c.failf("%s.height must be between 0 and %d", path, maxImageHeight)
	}
}

func (c *checker) item(path string, it *Item) {
	if it == nil {
		c.failf("%s is nil", path)
		return
	}
	if strings.TrimSpace(it.Title) == "" && strings.TrimSpace(it.Description) == "" {
		c.failf("%s needs a title or description", path)
	}
	c.contact(path+".author", it.Author)
	if it.GUID != nil {
		c.required(path+".guid.value", it.GUID.Value)
	}
	if it.Enclosure != nil {
		c.required(path+".enclosure.url", it.Enclosure.URL)
		c.required(path+".enclosure.type", it.Enclosure.MIMEType)
		if it.Enclosure.Length < 0 {
			c.failf("%s.enclosure.length must not be negative", path)
		}
	}
	c.categories(path+".categories", it.Categories)
}

// validate checks the elements RSS 2.0 requires: a channel with title, link
// and description, a title or description on every item, a value on GUIDs
// and categories, url and type on enclosures, url, title and link on the
// image (within the 144x400 size limit), email addresses in contact fields,
// and no negative lengths, sizes or TTLs.
func (f *Feed) validate() error {
	var c checker
	ch := f.Channel
	if ch == nil {
		c.failf("channel is required")
		return c.err
	}
	c.required("channel.title", ch.Title)
	c.required("channel.link", ch.Link)
	c.required("channel.description", ch.Description)
	c.contact("channel.managingEditor", ch.ManagingEditor)
	c.contact("channel.webMaster", ch.WebMaster)
	if ch.TTL < 0 {
		c.failf("channel.ttl must not be negative")
	}
	c.categories("channel.categories", ch.Categories)
	c.image("channel.image", ch.Image)
	for i, it := range ch.Items {
		c.item(fmt.Sprintf("channel.items[%d]", i), it)
	}
	return c.err
}
